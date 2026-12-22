<script lang="ts">
  import { untrack } from 'svelte';
  import type { z } from 'zod';
  import { Card, CardHeader, CardContent } from '@client/components/ui/card';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Input } from '@client/components/ui/input';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { queryKeys } from '../../lib/queries';
  import type { TierAdmin } from '../../../shared/contracts/admin';
  import {
    DONATION_MAX_DAILY,
    DONATION_MAX_TARGET,
    DonationActionResult,
    DonationTestResult,
    type DonatedConfigView,
    type DonationNodeOption,
    type DonationPlatformView,
    type DonationSettingsPatch,
  } from '../../../shared/contracts/configDonations';
  import {
    TEST_WORDS,
    capNote,
    nodeBlocked,
    nodeWarnings,
    platformNotices,
  } from './configDonationWords';

  /**
   * One donation platform: its settings and what needs the admin. The token is
   * write-only: it starts blank and is only sent when typed. Only what the
   * admin changed is sent, so a value FCP moved meanwhile is not put back.
   */
  interface Props {
    platform: DonationPlatformView;
    nodes: DonationNodeOption[];
    tiers: z.infer<typeof TierAdmin>[];
    configs: DonatedConfigView[];
  }
  let { platform, nodes, tiers, configs }: Props = $props();
  const qc = useQueryClient();

  // The form starts from what is saved, and is the admin's from then on.
  const init = untrack(() => platform);
  let token = $state('');
  let adsUrl = $state(init.adsUrl);
  let tierId = $state(init.tierId ?? '');
  let nodeIds = $state<string[]>([...init.nodeIds]);
  let target = $state<number | null>(init.target);
  let dailyLimit = $state<number | null>(init.dailyLimit);
  let enabled = $state(init.enabled);
  let confirmAll = $state(false);
  let testResult = $state<{ ok: boolean; message: string } | null>(null);

  const usable = $derived(tiers.filter((t) => t.backend === 'remnawave'));
  const tier = $derived(tiers.find((t) => t.id === tierId));
  const savedTier = $derived(tiers.find((t) => t.id === platform.tierId));
  const open = $derived(
    configs.filter((c) => c.state !== 'done' && c.state !== 'failed' && c.state !== 'withdrawing'),
  );
  const live = $derived(open.filter((c) => c.state === 'live' && c.active !== false).length);
  const notices = $derived(platformNotices(platform, nodes, savedTier));
  // Nodes that can be picked first; one already picked stays in sight whatever its state.
  const listed = $derived(
    [...nodes].sort(
      (a, b) =>
        Number(nodeBlocked(a, tierId) !== null) - Number(nodeBlocked(b, tierId) !== null) ||
        a.name.localeCompare(b.name),
    ),
  );
  const nodesChanged = $derived([...nodeIds].sort().join() !== [...platform.nodeIds].sort().join());

  // The settings the form was last filled from. When they change elsewhere, a
  // field the admin has not touched follows them, so Save never puts an old
  // value back; one they are editing stays theirs.
  let seen = init;
  $effect.pre(() => {
    const next = platform;
    untrack(() => {
      if (next === seen) return;
      if (adsUrl === seen.adsUrl) adsUrl = next.adsUrl;
      if (tierId === (seen.tierId ?? '')) tierId = next.tierId ?? '';
      if (target === seen.target) target = next.target;
      if (dailyLimit === seen.dailyLimit) dailyLimit = next.dailyLimit;
      if (enabled === seen.enabled) enabled = next.enabled;
      // The picks as edited, with what was added or taken off elsewhere since.
      const gone = seen.nodeIds.filter((id) => !next.nodeIds.includes(id));
      const added = next.nodeIds.filter((id) => !seen.nodeIds.includes(id));
      nodeIds = [...new Set([...nodeIds.filter((id) => !gone.includes(id)), ...added])];
      seen = next;
    });
  });

  const patch = $derived.by((): DonationSettingsPatch => {
    const out: DonationSettingsPatch = {};
    if (token.trim()) out.token = token.trim();
    if (adsUrl.trim() !== platform.adsUrl) out.adsUrl = adsUrl.trim();
    if (tierId && tierId !== platform.tierId) out.tierId = tierId;
    if (nodesChanged) out.nodeIds = [...nodeIds];
    if (target !== null && target !== platform.target) out.target = target;
    if (dailyLimit !== null && dailyLimit !== platform.dailyLimit) out.dailyLimit = dailyLimit;
    if (enabled !== platform.enabled) out.enabled = enabled;
    return out;
  });
  const dirty = $derived(Object.keys(patch).length > 0);

  $effect(() => {
    void token;
    testResult = null;
  });

  const refresh = () => qc.invalidateQueries({ queryKey: queryKeys.adminConfigDonations });

  const save = createMutation(() => ({
    mutationFn: (body: DonationSettingsPatch) =>
      apiClient.patch(`/api/v1/admin/config-donations/${platform.id}`, body, DonationActionResult),
    onSuccess: async () => {
      token = '';
      await refresh();
      // As the server keeps it (a pasted https:// is dropped).
      adsUrl = platform.adsUrl;
      toast.success('Saved');
    },
    onError: (err) => toast.error('Not saved', { description: apiErrorMessage(err) }),
  }));

  const test = createMutation(() => ({
    mutationFn: () =>
      apiClient.post(
        '/api/v1/admin/config-donations/test-connection',
        { platform: platform.id, ...(token.trim() ? { token: token.trim() } : {}) },
        DonationTestResult,
      ),
    onSuccess: (r) => {
      testResult = r.ok
        ? {
            ok: true,
            message: `The token works. This account has ${r.total} ${r.total === 1 ? 'config' : 'configs'} there, ${r.active} active.`,
          }
        : { ok: false, message: TEST_WORDS[r.code] ?? TEST_WORDS.unreachable! };
    },
    onError: (err) => (testResult = { ok: false, message: apiErrorMessage(err) }),
  }));

  const check = createMutation(() => ({
    mutationFn: () =>
      apiClient.post(
        '/api/v1/admin/config-donations/check-now',
        { platform: platform.id },
        DonationActionResult,
      ),
    onSuccess: () => {
      void refresh();
      toast.success('Checking now');
    },
    onError: (err) => toast.error('Could not start a check', { description: apiErrorMessage(err) }),
  }));

  const withdrawAll = createMutation(() => ({
    mutationFn: () =>
      apiClient.post(
        '/api/v1/admin/config-donations/withdraw',
        { platform: platform.id, all: true },
        DonationActionResult,
      ),
    onSuccess: () => {
      confirmAll = false;
      target = 0;
      void refresh();
      toast.success('Withdrawing every config');
    },
    onError: (err) => toast.error('Could not withdraw', { description: apiErrorMessage(err) }),
  }));

  function toggleNode(id: string, on: boolean) {
    nodeIds = on ? [...nodeIds, id] : nodeIds.filter((x) => x !== id);
  }
</script>

<Card class="mb-6">
  <CardHeader class="flex flex-row flex-wrap items-center justify-between gap-2">
    <h2 class="font-semibold">{platform.label}</h2>
    <p class="text-sm text-muted-foreground tabular-nums">
      {platform.enabled ? 'On' : 'Off'} · {live} of {platform.target} live
    </p>
  </CardHeader>
  <CardContent class="space-y-5">
    {#each notices as notice (notice)}
      <div
        role="status"
        class="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm"
      >
        <strong>Action needed.</strong>
        {notice}
      </div>
    {/each}

    <div class="grid gap-4 sm:grid-cols-2">
      <div>
        <label class="mb-1 block text-sm text-muted-foreground" for="cd-token">API token</label>
        <Input
          id="cd-token"
          type="password"
          autocomplete="off"
          bind:value={token}
          placeholder={platform.tokenSet ? 'set (leave blank to keep)' : 'from your donor account'}
        />
        <button
          type="button"
          class="mt-1.5 text-xs text-primary underline"
          onclick={() => test.mutate()}
          disabled={test.isPending}
        >
          {test.isPending ? 'Testing…' : 'Test connection'}
        </button>
        {#if testResult}
          <p
            role="status"
            class="mt-1 text-xs {testResult.ok ? 'text-emerald-600' : 'text-destructive'}"
          >
            {testResult.message}
          </p>
        {/if}
      </div>
      <div>
        <label class="mb-1 block text-sm text-muted-foreground" for="cd-ads">
          Link shown with your configs
        </label>
        <Input id="cd-ads" autocomplete="off" bind:value={adsUrl} placeholder="t.me/your_channel" />
        <p class="mt-1.5 text-xs text-muted-foreground">
          People using a config see this in their app.
        </p>
      </div>
      <div class="sm:col-span-2">
        <label class="mb-1 block text-sm text-muted-foreground" for="cd-tier">Tier</label>
        <select
          id="cd-tier"
          bind:value={tierId}
          class="min-h-9 w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm"
        >
          <option value="" disabled>Select a tier…</option>
          {#each usable as t (t.id)}
            <option value={t.id} disabled={!t.isActive}>
              {t.name} ({t.slug}){t.isActive ? '' : ', off'}
            </option>
          {/each}
        </select>
        {#if capNote(tier)}
          <p class="mt-1.5 text-xs text-muted-foreground">{capNote(tier)}</p>
        {/if}
      </div>
    </div>

    <fieldset>
      <legend class="mb-1 text-sm text-muted-foreground">Nodes</legend>
      <p class="mb-2 text-xs text-muted-foreground">
        Anyone can get a donated config, censors included, so the address in it can be blocked. Pick
        nodes you can accept that for.
      </p>
      {#if nodes.length === 0}
        <p class="text-sm text-muted-foreground">No nodes yet. Add one under Servers.</p>
      {:else}
        <ul class="divide-y divide-border rounded-lg border border-border">
          {#each listed as n (n.id)}
            {@const picked = nodeIds.includes(n.id)}
            {@const blocked = nodeBlocked(n, tierId)}
            <li>
              <label class="flex items-start gap-3 px-3 py-2.5 text-sm">
                <Checkbox
                  class="mt-0.5"
                  checked={picked}
                  disabled={blocked !== null && !picked}
                  onCheckedChange={(on) => toggleNode(n.id, on === true)}
                />
                <span class="min-w-0">
                  <span class="font-medium">{n.name}</span>
                  <span class="text-muted-foreground"> · {n.server} · {n.mode}</span>
                  {#if blocked}
                    <span
                      class="block text-xs {picked ? 'text-destructive' : 'text-muted-foreground'}"
                    >
                      {blocked}
                    </span>
                  {:else if nodeWarnings(n, tierId).length > 0}
                    <span class="block text-xs text-amber-600">
                      {nodeWarnings(n, tierId).join(' · ')}
                    </span>
                  {/if}
                </span>
              </label>
            </li>
          {/each}
        </ul>
      {/if}
    </fieldset>

    <div class="grid gap-4 sm:grid-cols-2">
      <div>
        <label class="mb-1 block text-sm text-muted-foreground" for="cd-target">
          Configs to keep live
        </label>
        <Input id="cd-target" type="number" min={0} max={DONATION_MAX_TARGET} bind:value={target} />
        <p class="mt-1.5 text-xs text-muted-foreground">
          FCP replaces ones that stop working. Lower it to withdraw some.
        </p>
      </div>
      <div>
        <label class="mb-1 block text-sm text-muted-foreground" for="cd-daily">
          New configs a day, at most
        </label>
        <Input
          id="cd-daily"
          type="number"
          min={1}
          max={DONATION_MAX_DAILY}
          bind:value={dailyLimit}
        />
        <p class="mt-1.5 text-xs text-muted-foreground tabular-nums">
          {platform.donatedToday} made today.
        </p>
      </div>
    </div>

    <label class="flex items-center gap-3 text-sm">
      <Checkbox checked={enabled} onCheckedChange={(on) => (enabled = on === true)} />
      <span>
        Donate to {platform.label}
        <span class="block text-xs text-muted-foreground">
          When off, nothing new is made. Configs already there stay and keep working.
        </span>
      </span>
    </label>

    <div class="flex flex-wrap items-center gap-2">
      <Button onclick={() => save.mutate(patch)} disabled={!dirty || save.isPending}>
        {save.isPending ? 'Saving…' : 'Save'}
      </Button>
      <Button
        variant="outline"
        onclick={() => check.mutate()}
        disabled={!platform.tokenSet || check.isPending}
      >
        Check now
      </Button>
      {#if open.length > 0}
        <Button variant="ghost" class="text-destructive" onclick={() => (confirmAll = true)}>
          Withdraw all
        </Button>
      {/if}
    </div>
  </CardContent>
</Card>

<AlertDialog.Root open={confirmAll} onOpenChange={(o) => (confirmAll = o)}>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title>Withdraw every config from {platform.label}?</AlertDialog.Title>
      <AlertDialog.Description>
        {open.length === 1 ? 'The donated config stops' : `All ${open.length} donated configs stop`}
        working for everyone using {open.length === 1 ? 'it' : 'them'}, and the number to keep live
        is set to 0. This cannot be undone.
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer>
      <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
      <AlertDialog.Action onclick={() => withdrawAll.mutate()} disabled={withdrawAll.isPending}>
        {withdrawAll.isPending ? 'Withdrawing…' : 'Withdraw all'}
      </AlertDialog.Action>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
