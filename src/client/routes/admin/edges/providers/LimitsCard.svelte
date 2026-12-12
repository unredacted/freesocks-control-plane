<script lang="ts">
  /**
   * Limits and template of one account: live-edge cap, daily allocation
   * budget, priority and the template it provisions from. One PATCH with only
   * the changed fields.
   *
   * Props:
   *   account: EdgeProviderAccountAdmin
   *   templates: EdgeTemplateAdmin[]       every template (filtered here to the ones this account can use)
   */
  import { untrack } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import { Label } from '@client/components/ui/label';
  import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
  } from '@client/components/ui/card';
  import * as Select from '@client/components/ui/select';
  import type {
    EdgeProviderAccountAdmin,
    EdgeTemplateAdmin,
  } from '../../../../../shared/contracts/edges';
  import {
    invalidateProviders,
    updateProvider,
    type ProviderPatch,
  } from '../../../../lib/edgesApi';
  import {
    DAILY_ALLOCATION_CEILING,
    MAX_LIVE_EDGES_CEILING,
  } from '../../../../../shared/contracts/edgeLimits';
  import NumberField from '../components/NumberField.svelte';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { effectiveTemplate } from '../templates/params';

  interface Props {
    account: EdgeProviderAccountAdmin;
    templates: EdgeTemplateAdmin[];
  }
  let { account, templates }: Props = $props();

  const qc = useQueryClient();
  const NONE = '__default__';

  const seed = untrack(() => ({
    maxLiveEdges: account.maxLiveEdges,
    dailyAllocationBudget: account.dailyAllocationBudget,
    priority: account.priority,
    defaultTemplateId: account.defaultTemplateId,
  }));
  let maxLiveEdges = $state(seed.maxLiveEdges);
  let dailyAllocationBudget = $state(seed.dailyAllocationBudget);
  let priority = $state(seed.priority);
  let defaultTemplateId = $state<string | null>(seed.defaultTemplateId);
  let badMax = $state(false);
  let badBudget = $state(false);
  let badPriority = $state(false);

  const usable = $derived(
    templates.filter(
      (t) =>
        t.provider === account.provider && (t.accountId === null || t.accountId === account.id),
    ),
  );
  const fallback = $derived(effectiveTemplate(templates, { ...account, defaultTemplateId: null }));

  const patch = $derived.by(() => {
    const p: ProviderPatch = {};
    if (maxLiveEdges !== account.maxLiveEdges) p.maxLiveEdges = maxLiveEdges;
    if (dailyAllocationBudget !== account.dailyAllocationBudget)
      p.dailyAllocationBudget = dailyAllocationBudget;
    if (priority !== account.priority) p.priority = priority;
    if (defaultTemplateId !== account.defaultTemplateId) p.defaultTemplateId = defaultTemplateId;
    return p;
  });
  const changed = $derived(Object.keys(patch).length);
  const templateMoves = $derived('defaultTemplateId' in patch);

  const save = createMutation(() => ({
    mutationFn: () => updateProvider(account.id, patch),
    onSuccess: () => {
      invalidateProviders(qc);
      toast.success('Account saved');
    },
    onError: (err: unknown) =>
      toast.error('Could not save the account', { description: edgeErrorMessage(err) }),
  }));
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-base">Limits and template</CardTitle>
    <CardDescription>
      Choose how many addresses this account can make and which settings to use for new ones.
    </CardDescription>
  </CardHeader>
  <CardContent class="space-y-4">
    <div class="grid gap-4 sm:grid-cols-3">
      <NumberField
        rangeInHelp={false}
        bind:value={maxLiveEdges}
        bind:invalid={badMax}
        label="Live addresses, at most"
        unit="addresses"
        min={1}
        max={MAX_LIVE_EDGES_CEILING}
        helper="No new address is made here once this many live in it."
      />
      <NumberField
        rangeInHelp={false}
        bind:value={dailyAllocationBudget}
        bind:invalid={badBudget}
        label="New addresses a day, at most"
        unit="per day"
        min={0}
        max={DAILY_ALLOCATION_CEILING}
        helper={`New addresses FCP may make here per day. ${account.allocationsToday} used today. Zero means no limit, allowed only in development.`}
      />
      <NumberField
        rangeInHelp={false}
        bind:value={priority}
        bind:invalid={badPriority}
        label="Priority"
        helper="Among accounts that fit, the lower number goes first. On a tie, the cheaper address."
      />
    </div>

    <div class="max-w-md space-y-1.5">
      <Label for="acct-template">Template</Label>
      <Select.Root
        type="single"
        value={defaultTemplateId ?? NONE}
        onValueChange={(v) => (defaultTemplateId = v === NONE ? null : v)}
      >
        <Select.Trigger id="acct-template" class="w-full">
          {defaultTemplateId === null
            ? `Automatic${fallback ? ` (${fallback.name})` : ''}`
            : (usable.find((t) => t.id === defaultTemplateId)?.name ??
              'A template that was removed')}
        </Select.Trigger>
        <Select.Content>
          <Select.Item value={NONE}>
            Automatic{fallback ? ` (${fallback.name})` : ''}
          </Select.Item>
          {#each usable as t (t.id)}
            <Select.Item value={t.id}>{t.name}</Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
      {#if templateMoves}
        <p class="text-xs text-amber-700 dark:text-amber-300">
          Saving can clear trust for locations that use this template. Existing addresses keep their
          settings.
        </p>
      {/if}
    </div>

    <div class="flex items-center justify-end gap-3">
      {#if changed > 0}
        <span class="text-xs text-muted-foreground">
          {changed} change{changed === 1 ? '' : 's'} not saved
        </span>
      {/if}
      <Button
        disabled={changed === 0 || badMax || badBudget || badPriority || save.isPending}
        onclick={() => save.mutate()}
      >
        {save.isPending ? 'Saving' : 'Save'}
      </Button>
    </div>
  </CardContent>
</Card>
