<script lang="ts">
  /**
   * The Common lines of Settings (`/admin/servers/settings`, drawn by
   * ../EdgesSettings.svelte above the topic list): about fifteen switches and
   * numbers, one line each under small headings (./everyday.ts; which ones is
   * the owner's pick). Each saves on its own: a switch when it is flipped, a
   * number on Enter or when its field is left. Turning automatic replacement on
   * and pausing new work ask first. Every other knob is in a topic group.
   *
   * URL state: `?field=<id>` scrolls to one line and marks it (a deep link from
   * Overview, Nodes or an alert; an id a line covers opens that line).
   *
   * Writes: `POST edges/automation`, `PATCH edges/config` (one key),
   * `POST edges/maintenance/freeze|thaw`, `PATCH servers/config`,
   * `PATCH sni/config {enabled}`. The spending limit is read here and set on
   * each provider account.
   */
  import DirtyNavigationGuard from '@client/lib/DirtyNavigationGuard.svelte';
  import { tick } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Bot from '@lucide/svelte/icons/bot';
  import Radar from '@lucide/svelte/icons/radar';
  import Users from '@lucide/svelte/icons/users';
  import Server from '@lucide/svelte/icons/server';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Switch } from '@client/components/ui/switch';
  import Link from '@client/components/Link.svelte';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { codeExplain, codeFix, codeLabel } from '@client/lib/edgeCodes';
  import {
    clientCheckStatusQuery,
    edgeConfigQuery,
    edgeKeys,
    freezeMaintenance,
    invalidateConfig,
    invalidateOverview,
    maintenanceQuery,
    patchEdgeConfig,
    providersQuery,
    setEdgeAutomation,
    thawMaintenance,
  } from '@client/lib/edgesApi';
  import { invalidateServers, patchServerConfig, serverSummaryQuery } from '@client/lib/serversApi';
  import { invalidateSni, patchSniConfig, sniConfigQuery } from '@client/lib/sniApi';
  import { ApiCallError } from '@client/lib/api';
  import AdminListState from '../../AdminListState.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import { codeOf } from '../../servers/lib/run';
  import { serverErrorWords } from '../../servers/lib/words';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { edgesPaths } from '../lib/routes';
  import { money } from '../lib/planWords';
  import { relativeTime } from '../lib/time';
  import { sniErrorWords } from '../names/lib/words';
  import { spendSummary } from '../providers/spendWords';
  import { automationState } from '../simple/runWords';
  import { ConfigForm } from './form.svelte';
  import { fieldDomId } from './search';
  import {
    COMMON_LABEL,
    EVERYDAY,
    EVERYDAY_HEADINGS,
    commonRowOf,
    spendLimitWords,
    type EverydayRow,
  } from './everyday';
  import { minutesWords } from './minutes';
  import SettingNumber from './SettingNumber.svelte';
  import SettingRow from './SettingRow.svelte';

  const qc = useQueryClient();
  const config = edgeConfigQuery();
  const form = new ConfigForm(() => config.data);
  const maintenance = maintenanceQuery();
  const servers = serverSummaryQuery();
  const sni = sniConfigQuery();
  const providers = providersQuery();
  const clientCheck = clientCheckStatusQuery();

  const ICONS = { automation: Bot, checks: Radar, members: Users, backends: Server } as const;
  const rowsOf = (h: string) => EVERYDAY.filter((r) => r.heading === h);

  const replaces = $derived(config.data ? automationState(config.data.config).replaces : false);
  const clientCheckReady = $derived(
    clientCheck.data?.configured === true && clientCheck.data.health?.ok === true,
  );
  const spend = $derived(spendSummary(providers.data?.accounts ?? []));
  const observable = $derived((servers.data?.instances ?? []).some((i) => i.observable));
  const writable = $derived((servers.data?.instances ?? []).some((i) => i.writable));

  // The line being saved (its control is disabled meanwhile), and each number's message.
  const saving = new SvelteSet<string>();
  let drafts = $state<Record<string, boolean>>({});
  let epoch = $state(0);
  let failures = $state<Record<string, string | null>>({});
  let errors = $state<Record<string, string | null>>({});

  async function run(id: string, work: () => Promise<unknown>, done: string): Promise<void> {
    saving.add(id);
    failures[id] = null;
    try {
      await work();
      toast.success(done);
    } catch (e) {
      // SettingNumber owns its draft and retry message.
      if (typeof form.base[id] !== 'number') failures[id] = edgeErrorMessage(e);
      throw e;
    } finally {
      saving.delete(id);
    }
  }

  /** One key of the edge config, as one flat patch; warnings about what was stored follow. */
  async function saveEdge(path: string, value: unknown, label: string): Promise<void> {
    await run(
      path,
      async () => {
        // The edit shows at once and stays until the config is read again (no flicker back).
        form.set(path, value);
        try {
          const res = await patchEdgeConfig(form.patch([path]));
          for (const w of res.warnings) {
            const code = w.replace(/^edge\./, '');
            toast.warning(codeLabel(code), {
              description: [codeExplain(code), codeFix(code)].filter(Boolean).join(' '),
            });
          }
          await qc.refetchQueries({ queryKey: edgeKeys.config });
        } finally {
          form.discard([path]);
          invalidateConfig(qc);
        }
      },
      `${label}: saved.`,
    );
  }

  // --- the one automation switch (turning it on asks first)
  let automationOpen = $state(false);
  async function setAutomation(on: boolean): Promise<void> {
    await run(
      'automation',
      async () => {
        await setEdgeAutomation(on);
        invalidateConfig(qc);
      },
      on ? 'Automatic replacement is on.' : 'Automatic replacement is paused.',
    );
  }

  // --- pause new work (pausing asks first, with an optional reason)
  let pauseOpen = $state(false);
  let pauseGuard: DirtyNavigationGuard;
  let reason = $state('');
  async function pause(): Promise<void> {
    saving.add('maintenance.pause');
    try {
      const view = await freezeMaintenance(reason.trim() || undefined);
      qc.setQueryData(edgeKeys.maintenance, view);
      reason = '';
      invalidateConfig(qc);
      invalidateOverview(qc);
      toast.success('New address work is paused. Running work finishes.');
    } finally {
      saving.delete('maintenance.pause');
    }
  }
  async function resume(): Promise<void> {
    await run(
      'maintenance.pause',
      async () => {
        const view = await thawMaintenance();
        qc.setQueryData(edgeKeys.maintenance, view);
        invalidateConfig(qc);
        invalidateOverview(qc);
      },
      'New address work is allowed again.',
    );
  }

  // --- the backend switches
  async function setPanel(
    key: 'manage.observe' | 'manage.enabled' | 'nodes.fleetToken',
    on: boolean,
  ): Promise<void> {
    saving.add(key);
    failures[key] = null;
    try {
      await patchServerConfig({ [key]: on });
      toast.success(
        key === 'manage.observe'
          ? on
            ? 'Backends are read every ten minutes.'
            : 'Backends are no longer read on a schedule.'
          : key === 'nodes.fleetToken'
            ? on
              ? 'The node role token acts for every node again.'
              : 'Each node now needs its own token.'
            : on
              ? 'Changes from here are on.'
              : 'Changes from here are off.',
      );
    } catch (e) {
      failures[key] = serverErrorWords(codeOf(e));
    } finally {
      saving.delete(key);
      invalidateServers(qc);
      invalidateSni(qc);
    }
  }

  async function setSniLists(on: boolean): Promise<void> {
    saving.add('sni.enabled');
    failures['sni.enabled'] = null;
    try {
      await patchSniConfig({ enabled: on });
      toast.success(on ? 'SNI lists are on.' : 'SNI lists are off.');
    } catch (e) {
      failures['sni.enabled'] = sniErrorWords(
        e instanceof ApiCallError ? e.payload.error.code : null,
      );
    } finally {
      saving.delete('sni.enabled');
      invalidateSni(qc);
    }
  }

  // --- a deep link to one line (`?field=`)
  const fieldParam = searchParam('field', '');
  let flash = $state<string | null>(null);
  let handled: string | null = null;
  const ready = $derived(!!config.data);
  $effect(() => {
    const raw = commonRowOf(fieldParam.value)?.id;
    if (!ready || !raw || handled === raw) return;
    handled = raw;
    const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    void tick().then(() => {
      document
        .getElementById(fieldDomId(raw))
        ?.scrollIntoView({ block: 'center', behavior: smooth ? 'smooth' : 'auto' });
      flash = raw;
      setTimeout(() => {
        if (flash === raw) flash = null;
      }, 2500);
    });
  });

  const switchClass =
    'relative shrink-0 max-sm:before:absolute max-sm:before:-inset-y-3 max-sm:before:-inset-x-1';
</script>

{#snippet controlOf(r: EverydayRow, domId: string)}
  {@const hint = `${domId}-hint`}
  {@const busy = saving.has(r.id)}
  {#if r.kind === 'automation'}
    <Switch
      id={`${domId}-c`}
      class={switchClass}
      disabled={busy}
      aria-describedby={hint}
      bind:checked={
        () => replaces,
        (v) => {
          if (v) automationOpen = true;
          else void setAutomation(false).catch(() => {});
        }
      }
    />
  {:else if r.kind === 'edge-switch'}
    <Switch
      id={`${domId}-c`}
      class={switchClass}
      disabled={busy}
      aria-describedby={hint}
      bind:checked={
        () => form.bool(r.path), (v) => void saveEdge(r.path, v, r.label).catch(() => {})
      }
    />
  {:else if r.kind === 'edge-number'}
    {#key epoch}
      <SettingNumber
        id={`${domId}-c`}
        describedBy={hint}
        value={form.num(r.path)}
        bounds={form.bounds(r.path)}
        unit={r.unit}
        disabled={busy}
        bind:dirty={() => drafts[r.id] ?? false, (v) => (drafts[r.id] = v)}
        bind:error={() => errors[r.id] ?? null, (v) => (errors[r.id] = v)}
        onSave={(n) => saveEdge(r.path, n, r.label)}
      />
    {/key}
  {:else if r.kind === 'spend'}
    <span class="max-w-28 text-sm font-medium tabular-nums [overflow-wrap:anywhere]">
      {providers.data ? spendLimitWords(spend.caps, money) : '…'}
    </span>
    <Link
      href={edgesPaths.providers()}
      class="text-primary inline-flex items-center max-sm:min-h-11 text-[12.5px] whitespace-nowrap underline underline-offset-4"
    >
      Providers
    </Link>
  {:else if r.kind === 'pause'}
    <Switch
      id={`${domId}-c`}
      class={switchClass}
      disabled={busy || !maintenance.data}
      aria-describedby={hint}
      bind:checked={
        () => maintenance.data?.frozen === true,
        (v) => {
          if (v) pauseOpen = true;
          else void resume().catch(() => {});
        }
      }
    />
  {:else if r.kind === 'panel'}
    <Switch
      id={`${domId}-c`}
      class={switchClass}
      disabled={busy || !servers.data}
      aria-describedby={hint}
      bind:checked={() => servers.data?.config[r.key] === true, (v) => void setPanel(r.key, v)}
    />
  {:else if r.kind === 'sni'}
    <Switch
      id={`${domId}-c`}
      class={switchClass}
      disabled={busy || !sni.data}
      aria-describedby={hint}
      bind:checked={() => sni.data?.config.enabled === true, (v) => void setSniLists(v)}
    />
  {/if}
{/snippet}

{#snippet note(r: EverydayRow)}
  {@const source =
    r.kind === 'pause'
      ? maintenance
      : r.kind === 'spend'
        ? providers
        : r.kind === 'panel'
          ? servers
          : r.kind === 'sni'
            ? sni
            : null}
  {#if !saving.has(r.id) && !failures[r.id]}
    {#if r.kind === 'automation' && !replaces}
      <span class="text-muted-foreground">Review before turning on</span>
    {:else if r.kind === 'pause' && !maintenance.data?.frozen}
      <span class="text-muted-foreground">Review before pausing</span>
    {/if}
  {/if}
  {#if source?.isError}
    <p class="text-destructive m-0" role="alert">
      Could not refresh this setting.
      <button type="button" class="min-h-11 underline" onclick={() => source.refetch()}>
        Retry
      </button>
    </p>
  {/if}
  {#if errors[r.id]}
    <p id={`${fieldDomId(r.id)}-c-error`} class="text-destructive m-0" role="alert">
      {errors[r.id]}
    </p>
  {:else if failures[r.id]}
    <p class="text-destructive m-0" role="alert">
      Save failed. {failures[r.id]} Try the switch again.
    </p>
  {:else if saving.has(r.id)}
    <p role="status">Saving…</p>
  {/if}
  {#if r.kind === 'edge-number' || r.kind === 'edge-switch'}
    {@const original = form.defaultOf(r.path)}
    {#if original !== undefined && form.base[r.path] !== original}
      <span class="text-primary">
        Changed · Default {r.kind === 'edge-number'
          ? r.unit === 'min' && typeof original === 'number'
            ? minutesWords(original)
            : `${original} ${r.unit}`
          : original
            ? 'on'
            : 'off'}
      </span>
    {/if}
  {:else if r.kind === 'pause' && maintenance.data?.frozen}
    <p class="text-warning m-0 font-medium">
      Paused{maintenance.data.since ? ` ${relativeTime(maintenance.data.since)}` : ''}{maintenance
        .data.reason
        ? ` · ${maintenance.data.reason}`
        : ''}
      <span class="block">Turn off the pause to resume new work.</span>
    </p>
  {:else if r.kind === 'spend' && spend.atCap.length > 0}
    <p class="text-warning m-0">At its limit: {spend.atCap.join(', ')}.</p>
  {:else if r.kind === 'panel' && r.key !== 'nodes.fleetToken' && servers.data && !(r.key === 'manage.observe' ? observable : writable)}
    <p class="text-muted-foreground m-0">
      {r.key === 'manage.observe'
        ? 'No backend here can be read yet.'
        : 'No backend here can be changed yet.'}
    </p>
  {/if}
{/snippet}

<section aria-labelledby="settings-common" class="space-y-3">
  <h2 id="settings-common" class="m-0 text-base font-semibold">
    {COMMON_LABEL}
    <span class="text-muted-foreground ms-2 text-[13px] font-normal">
      Switches save at once. Numbers save on Enter or when you leave the field.
    </span>
  </h2>

  {#if config.isPending}
    <div class="space-y-4">
      <Skeleton class="h-64 rounded-xl" />
      <Skeleton class="h-32 rounded-xl" />
    </div>
  {:else if config.isError && !config.data}
    <AdminListState error={config.error} onRetry={() => config.refetch()} />
  {:else if config.data}
    <div class="grid items-start gap-4 xl:grid-cols-2">
      {#each EVERYDAY_HEADINGS as h (h.id)}
        <Card
          class={h.id === 'automation' ? 'xl:row-span-3' : undefined}
          label={h.label}
          icon={ICONS[h.id]}
        >
          {#each rowsOf(h.id) as r (r.id)}
            {@const domId = fieldDomId(r.id)}
            <SettingRow
              id={domId}
              label={r.label}
              hint={r.hint}
              labelFor={r.kind === 'spend' ? undefined : `${domId}-c`}
              flash={flash === r.id}
              stack={r.kind === 'edge-number' || r.kind === 'spend'}
            >
              {#snippet control()}{@render controlOf(r, domId)}{/snippet}
              {#snippet message()}{@render note(r)}{/snippet}
            </SettingRow>
          {/each}
        </Card>
      {/each}
    </div>
  {/if}
</section>

<ConfirmDialog
  bind:open={automationOpen}
  title="Turn on automatic replacement?"
  confirmLabel="Turn on"
  onConfirm={() => setAutomation(true)}
>
  {#if maintenance.data?.frozen}<p>
      New address work is paused. Replacements wait until you resume it.
    </p>{/if}
  {#if clientCheckReady}
    <p>
      FCP creates a billable replacement only when an address looks blocked. It tests the new
      address with sing-box and Xray before moving members.
    </p>
    <p>
      With 2 addresses in use, members use the other one during a replacement. With 1, members in
      the blocking country wait about 10 to 15 minutes.
    </p>
  {:else}
    <p>
      Your provider bills one spare per transport. FCP can switch any fronted node to a tested spare
      when an address looks blocked.
    </p>
    <p>Test each new spare in Action needed before FCP can use it.</p>
  {/if}
</ConfirmDialog>

<ConfirmDialog
  bind:open={pauseOpen}
  onCancel={() => {
    if (reason.trim()) {
      pauseOpen = true;
      pauseGuard.request(() => (pauseOpen = false));
    }
  }}
  title="Pause new address work?"
  body="Running jobs finish. Until you resume, FCP cannot create addresses, activate spares or replace blocked addresses, even by hand."
  confirmLabel="Pause new work"
  danger
  onConfirm={pause}
>
  <div class="mt-3 space-y-1.5">
    <Label for="everyday-pause-reason">Reason (optional)</Label>
    <Input
      id="everyday-pause-reason"
      maxlength={200}
      placeholder="Backend upgrade in progress"
      bind:value={reason}
    />
  </div>
</ConfirmDialog>

<DirtyNavigationGuard
  label="Common settings"
  dirty={Object.values(drafts).some(Boolean)}
  saving={saving.size > 0}
  onDiscard={() => {
    epoch++;
    drafts = {};
    errors = {};
  }}
/>
<DirtyNavigationGuard
  bind:this={pauseGuard}
  label="Pause new address work"
  dirty={pauseOpen && !!reason.trim()}
  saving={pauseOpen && saving.has('maintenance.pause')}
  onDiscard={() => {
    reason = '';
    pauseOpen = false;
  }}
/>
