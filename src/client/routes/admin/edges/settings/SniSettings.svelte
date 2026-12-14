<script lang="ts">
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, patchSniConfig, sniConfigQuery } from '@client/lib/sniApi';
  import { cn } from '@client/lib/utils';
  import {
    KNOB_GROUPS,
    changedFromDefault,
    groupErrors,
    groupPatch,
    knobDefault,
    knobValue,
    knobsOf,
    type Knob,
    type KnobGroup,
  } from '../names/lib/sniKnobs';
  import { sniErrorWords } from '../names/lib/words';
  import { sniKnobEntryId } from './fields';
  import { fieldDomId } from './search';
  import PendingChanges from './PendingChanges.svelte';

  let {
    group,
    field,
    flash,
    related,
  }: {
    group: KnobGroup;
    field?: string;
    flash?: string | null;
    related?: import('svelte').Snippet;
  } = $props();
  const qc = useQueryClient();
  const config = sniConfigQuery();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const knobs = $derived(knobsOf(group));
  const title = $derived(
    { lists: 'List checks', checks: 'Country check limits', find: 'Search limits' }[group],
  );
  const description = $derived(KNOB_GROUPS.find((g) => g.id === group)?.description);
  let expanded = $derived(knobs.slice(1).some((k) => sniKnobEntryId(k.id) === field));
  let edits = $state<Record<string, string>>({});
  let saving = $state(false);
  let failure = $state<string | null>(null);
  let bar = $state<PendingChanges>();
  const current = (k: Knob) => (config.data ? knobValue(config.data, k) : k.default);
  const values = $derived(
    Object.fromEntries(knobs.map((k) => [k.id, edits[k.id] ?? String(current(k))])),
  );
  const errors = $derived(groupErrors(group, values));
  const invalid = $derived(Object.keys(errors).length > 0);
  const changes = $derived(
    knobs
      .filter(
        (k) => edits[k.id] !== undefined && (errors[k.id] || Number(edits[k.id]) !== current(k)),
      )
      .map((k) => ({ label: k.label, from: String(current(k)), to: edits[k.id] || 'empty' })),
  );

  function discard() {
    edits = {};
    failure = null;
  }
  function useDefaults() {
    failure = null;
    edits = Object.fromEntries(knobs.map((k) => [k.id, String(k.default)]));
    if (knobs.slice(1).some((k) => current(k) !== k.default)) expanded = true;
  }
  async function save() {
    if (!config.data || saving) return;
    const patch = groupPatch(group, edits, config.data);
    if (!patch) return;
    saving = true;
    failure = null;
    try {
      await patchSniConfig(patch);
      invalidateSni(qc);
      await config.refetch({ cancelRefetch: false });
      discard();
      toast.success(`${title} saved.`);
    } catch (e) {
      failure = sniErrorWords(codeOf(e));
    } finally {
      saving = false;
    }
  }
</script>

{#snippet control(k: Knob)}
  {@const entry = sniKnobEntryId(k.id)}
  {@const id = fieldDomId(entry)}
  {@const error = errors[k.id]}
  <div
    {id}
    class={cn(
      'min-w-0 space-y-1.5 rounded-md',
      flash === entry && 'ring-ring/60 ring-offset-card ring-2 ring-offset-4',
    )}
  >
    <Label for="{id}-input">{k.label}</Label>
    <div class="flex items-center gap-2">
      <Input
        id="{id}-input"
        class="h-11 w-40 sm:h-10"
        type="number"
        inputmode="numeric"
        min={k.min}
        max={k.max}
        autocomplete="off"
        value={values[k.id]}
        aria-invalid={error ? true : undefined}
        aria-describedby="{id}-help"
        oninput={(event) => {
          failure = null;
          edits[k.id] = event.currentTarget.value;
        }}
      />
      <span class="text-muted-foreground">{k.unit}</span>
    </div>
    <p id="{id}-help" class="text-muted-foreground m-0 text-[13px]">
      {#if error}<span class="text-destructive block" role="alert">{error}</span>{/if}
      {knobDefault(k)}
      {k.help}
    </p>
  </div>
{/snippet}

{#if config.isPending}
  <p role="status" class="text-muted-foreground text-sm">Loading…</p>
  {@render related?.()}
{:else if config.data}
  {@const changed = changedFromDefault(group, config.data)}
  <form
    class="bg-card rounded-xl border text-sm"
    aria-label={title}
    novalidate
    onsubmit={(e) => {
      e.preventDefault();
      bar?.review();
    }}
  >
    <fieldset disabled={saving} class="min-w-0">
      <div class="flex flex-wrap items-center justify-between gap-2 px-4 pt-4">
        <div class="flex flex-wrap items-center gap-2">
          <h2 class="m-0 text-[15px] font-semibold">{title}</h2>
          {#if changes.length}
            <Badge variant="success">
              {changes.length}
              {changes.length === 1 ? 'edit' : 'edits'}
            </Badge>
          {:else if changed}
            <Badge variant="info">{changed} changed from default</Badge>
          {/if}
        </div>
        {#if changes.length || changed || invalid}
          <Button variant="ghost" size="sm" class="max-sm:h-11" type="button" onclick={useDefaults}>
            Use the defaults
          </Button>
        {/if}
      </div>
      <p class="text-muted-foreground m-0 px-4 text-[13px]">{description}</p>
      <div class={cn('grid gap-5 p-4', (expanded || group !== 'lists') && 'sm:grid-cols-2')}>
        {#each knobs as k, i (k.id)}
          {#if group !== 'lists' || i === 0 || expanded}
            {@render control(k)}
          {/if}
        {/each}
      </div>
      {#if group === 'lists'}
        <button
          type="button"
          class="hover:bg-muted/40 flex min-h-11 w-full items-center justify-between gap-2 border-t px-4 text-start font-semibold"
          aria-expanded={expanded}
          disabled={invalid && expanded}
          onclick={() => (expanded = !expanded)}
        >
          Other list checks
          <ChevronDown class={cn('size-4', expanded && 'rotate-180')} aria-hidden="true" />
        </button>
      {/if}
      <button class="sr-only" type="submit" tabindex="-1" disabled={invalid || !changes.length}>
        Review list changes
      </button>
    </fieldset>
  </form>
  {@render related?.()}
  <PendingChanges
    bind:this={bar}
    label={title}
    {changes}
    {invalid}
    {saving}
    error={failure}
    note={group === 'lists' ? 'These checks apply to every SNI list.' : description}
    onSave={save}
    onDiscard={discard}
  />
{:else if config.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(config.error))}</p>
  {@render related?.()}
{/if}
