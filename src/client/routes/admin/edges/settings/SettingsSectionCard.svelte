<script lang="ts" module>
  /** Non-config parts of a section's patch (write-only secrets), with their diff lines. */
  export interface ExtraChanges {
    patch: Record<string, unknown>;
    lines: string[];
  }
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import PendingChanges from './PendingChanges.svelte';
  import { Button } from '@client/components/ui/button';
  import {
    edgeKeys,
    fetchEdgeConfig,
    invalidateConfig,
    patchEdgeConfig,
  } from '@client/lib/edgesApi';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { codeExplain, codeFix, codeLabel } from '@client/lib/edgeCodes';
  import {
    adjustedValues,
    flattenConfig,
    formatConfigValue,
    type AdjustedValue,
    type FlatConfig,
  } from './configDiff';
  import { ALL_FIELDS } from './fields';
  import { minutesWords } from './minutes';
  import type { ConfigForm } from './form.svelte';

  interface Props {
    id: string;
    title: string;
    scope?: string;
    description: string;
    form: ConfigForm;
    paths: string[];
    note?: string;
    extra?: () => ExtraChanges | null;
    onSaved?: () => void;
    children: Snippet;
  }
  let { id, title, scope, description, form, paths, note, extra, onSaved, children }: Props =
    $props();

  const qc = useQueryClient();
  const changes = $derived(form.changes(paths));
  const extraChanges = $derived(extra?.() ?? null);
  const invalid = $derived(form.hasInvalid(paths));

  let adjusted = $state<AdjustedValue[]>([]);
  // Bumped on save / discard: remounts the fields so a half-typed number is dropped too.
  let epoch = $state(0);

  const save = createMutation(() => ({
    mutationFn: async () => {
      const sent: FlatConfig = form.patch(paths);
      const body = { ...sent, ...(extraChanges?.patch ?? {}) };
      const res = await patchEdgeConfig(body);
      const fresh = await qc.fetchQuery({
        queryKey: edgeKeys.config,
        queryFn: fetchEdgeConfig,
        staleTime: 0,
      });
      return { res, sent, fresh };
    },
    onSuccess: ({ res, sent, fresh }) => {
      adjusted = adjustedValues(sent, flattenConfig(fresh.config));
      form.discard(paths);
      epoch++;
      onSaved?.();
      invalidateConfig(qc);
      const n = res.changedKeys.length;
      toast.success(
        n === 0
          ? `${title}: nothing needed saving.`
          : `${title}: saved ${n} ${n === 1 ? 'setting' : 'settings'}.`,
      );
      // Notices about what was stored (never refusals), e.g. a drain shorter than refreshes.
      for (const w of res.warnings) {
        const code = w.replace(/^edge\./, '');
        toast.warning(codeLabel(code), {
          description: [codeExplain(code), codeFix(code)].filter(Boolean).join(' '),
        });
      }
    },
  }));

  function discard() {
    form.discard(paths);
    epoch++;
    onSaved?.();
    save.reset();
  }
</script>

<section id={`settings-${id}`} class="scroll-mt-20 [overflow-wrap:anywhere]" aria-label={title}>
  <div class="bg-card rounded-xl border p-4 sm:p-5">
    <h2 class="m-0 text-base font-semibold">{title}</h2>
    <p class="text-muted-foreground mb-5 text-[13px]">{description}</p>
    <div inert={save.isPending}>
      {#key epoch}
        {@render children()}
      {/key}
    </div>
    {#if adjusted.length > 0}
      <div
        class="mt-4 rounded-md border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sm"
        role="status"
      >
        <p class="font-medium">The server stored some values differently</p>
        <ul class="mt-1 space-y-0.5">
          {#each adjusted as a (a.display)}
            <li>
              <code class="text-xs">{a.display}</code>: you sent {formatConfigValue(a.sent)}, stored
              as {formatConfigValue(a.stored)}
            </li>
          {/each}
        </ul>
        <Button variant="ghost" size="xs" class="mt-1" onclick={() => (adjusted = [])}>
          Dismiss
        </Button>
      </div>
    {/if}
  </div>
  <PendingChanges
    label={scope && scope !== title ? `${scope} / ${title}` : title}
    changes={[
      ...changes.map((c) => {
        const f = ALL_FIELDS.find((x) => x.path === c.display);
        // A knob in minutes reads as hours from 120 on, as in its field.
        const words = (v: unknown) =>
          f?.kind === 'number' && f.unit === 'min' && typeof v === 'number'
            ? minutesWords(v)
            : formatConfigValue(v);
        return { label: f?.label ?? c.display, from: words(c.from), to: words(c.to) };
      }),
      ...(extraChanges?.lines ?? []).map((label) => ({ label })),
    ]}
    {invalid}
    {note}
    saving={save.isPending}
    error={save.isError ? edgeErrorMessage(save.error) : null}
    onDiscard={discard}
    onSave={() => save.mutate()}
  />
</section>
