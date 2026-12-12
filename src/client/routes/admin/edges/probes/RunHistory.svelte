<script lang="ts">
  /**
   * Run history of one address (the row picked in the matrix, `?target=`):
   * its 24-hour bars per country, then its runs grouped by ROUND (every run
   * one request made), newest first. A round says when it was asked, whether
   * it is still out, which control countries it asked and, for a way in, what
   * it decided per country. Each run is one line: source, path, check, a pill
   * for its state and ok / failing per country (controls apart). With no row
   * picked, the panel stays hidden.
   *
   * Props:
   *   targetKey: string | null   `edge:<id>` | `relay:<id>` | `domain:<id>` | `custom:<id>`
   *   country?: string | null    only this country's bars and results
   *   onClose?: () => void       close it (the matrix row stays)
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { tick } from 'svelte';
  import History from '@lucide/svelte/icons/history';
  import X from '@lucide/svelte/icons/x';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import {
    edgeCountriesQuery,
    invalidateProbes,
    probeHistoryQuery,
    probeMatrixQuery,
    probeRunsQuery,
    requestProbes,
  } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import type { PillKind } from '../../servers/ui/parts';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { ROUND_RESULT_WORDS, countryReasonSentence, probeFailureWords } from '../lib/statusWords';
  import { relativeTime } from '../lib/time';
  import {
    PROBE_CHECK_LABELS,
    PROBE_RUN_STATUS_LABELS,
    PROBE_SOURCE_LABELS,
    PROBE_TRIGGER_LABELS,
    countryTally,
    familyLabel,
    groupRounds,
    networkMix,
    probeRequestSummary,
  } from './matrix';
  import { comparedWith, reachCountry, targetName } from './reachWords';

  interface Props {
    targetKey: string | null;
    country?: string | null;
    onClose?: () => void;
  }
  let { targetKey, country = null, onClose }: Props = $props();

  const qc = useQueryClient();
  const matrix = probeMatrixQuery();
  const history = probeHistoryQuery();
  const runs = probeRunsQuery(() => targetKey);
  const edgeId = $derived(targetKey?.startsWith('edge:') ? targetKey.slice(5) : null);
  const countries = edgeCountriesQuery({ enabled: () => edgeId !== null });
  const target = $derived(matrix.data?.targets.find((t) => t.key === targetKey) ?? null);
  const rounds = $derived(groupRounds(runs.data?.runs ?? []));
  const bars = $derived.by(() => {
    const h = history.data?.targets.find((t) => `${t.targetKind}:${t.targetRef}` === targetKey);
    const all = h?.countries ?? [];
    return country ? all.filter((c) => c.country === country) : all;
  });

  /** Per checked country, what the round decided, when it is the one on record there. */
  function decided(roundId: string | null): Array<{ country: string; text: string }> {
    if (!roundId || !edgeId) return [];
    const edge = countries.data?.edges.find((e) => e.edgeId === edgeId);
    return (edge?.countries ?? [])
      .filter((c) => c.lastRound?.roundId === roundId && (!country || c.country === country))
      .map((c) => {
        const r = c.lastRound!;
        const why = countryReasonSentence(r.reason);
        return {
          country: c.country,
          text: `${ROUND_RESULT_WORDS[r.result].label}. ${why ?? ROUND_RESULT_WORDS[r.result].sentence} ${r.ok} ok, ${r.fail} failing on ${r.networks} ${r.networks === 1 ? 'network' : 'networks'}.`,
        };
      });
  }
  const nameOf = (c: string) => countryName(c, 'en');
  const controlsOf = (rs: { controls: string[] }[]) => [...new Set(rs.flatMap((r) => r.controls))];
  const STATUS_KIND: Record<string, PillKind> = {
    requested: 'busy',
    running: 'busy',
    finished: 'muted',
    failed: 'bad',
    timeout: 'warn',
  };

  async function close() {
    const key = targetKey;
    onClose?.();
    await tick();
    Array.from(document.querySelectorAll<HTMLButtonElement>('[data-run-target]'))
      .find((button) => button.dataset.runTarget === key)
      ?.focus();
  }

  const probeNow = createMutation(() => ({
    mutationFn: (key: string) => requestProbes([key]),
    onSuccess: () => invalidateProbes(qc),
  }));
</script>

{#if targetKey}
  <div id="run-history" tabindex="-1" class="scroll-mt-4 rounded-xl max-xl:order-first">
    <Card
      label="Run history"
      icon={History}
      class="max-sm:[&_[data-slot=card-head]]:flex-wrap max-sm:[&_[data-slot=card-head]>div]:min-w-fit"
    >
      {#snippet right()}
        <Button
          size="sm"
          class="max-sm:min-h-11"
          variant="outline"
          disabled={probeNow.isPending}
          onclick={() => probeNow.mutate(targetKey)}
        >
          {probeNow.isPending ? 'Requesting…' : 'Probe now'}
        </Button>
        {#if onClose}
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label="Close the run history"
            class="max-sm:size-11"
            onclick={close}
          >
            <X aria-hidden="true" />
          </Button>
        {/if}
      {/snippet}
      <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
        <p class="m-0 font-mono text-[14px] font-medium break-all">
          {target ? targetName(target) : targetKey}
        </p>
        {#if probeNow.variables === targetKey}
          {#if probeNow.isError}
            <p role="alert" class="text-destructive mt-2 text-sm">
              {edgeErrorMessage(probeNow.error)}
            </p>
          {:else if probeNow.data}
            <p
              role="status"
              class="mt-2 text-sm"
              class:text-warning={probeNow.data.skipped.length > 0}
            >
              {probeRequestSummary(probeNow.data)}
            </p>
          {/if}
        {/if}
        {#if bars.length > 0}
          <ul class="mt-3 space-y-2" aria-label="Last 24 hours by country">
            {#each bars as b (b.country)}
              <li class="flex items-center gap-3">
                <span class="flex w-28 shrink-0 items-center gap-2 text-[13px]">
                  <Flag code={b.country} decorative />
                  {countryName(b.country, 'en')}
                </span>
                <CheckBars
                  states={b.bars}
                  height={18}
                  class="min-w-0 flex-1 [&>div]:gap-px [&_i]:min-w-px"
                  label={`${b.country}, last 24 hours`}
                />
              </li>
            {/each}
          </ul>
        {/if}
      </div>
      {#if runs.isPending}
        <div class="px-4 pb-4 sm:px-[18px]"><Skeleton class="h-10 w-full" /></div>
      {:else if runs.isError}
        <div class="px-4 pb-4 sm:px-[18px]">
          <AdminListState error={runs.error} onRetry={() => void runs.refetch()} />
        </div>
      {:else if rounds.length === 0}
        <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
          No runs yet. Use Probe now to request a check.
        </p>
      {:else}
        <ol class="border-border/70 border-t" aria-label="Rounds, newest first">
          {#each rounds as round (round.roundId ?? `run-${round.runs[0]!.id}`)}
            {@const controls = controlsOf(round.runs)}
            {@const verdicts = decided(round.roundId)}
            <li class="border-border/70 border-b px-4 py-3 last:border-b-0 sm:px-[18px]">
              <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
                <span class="font-semibold">Round</span>
                <span class="text-muted-foreground" title={round.requestedAt}>
                  {relativeTime(round.requestedAt)} · {round.runs.length}
                  {round.runs.length === 1 ? 'run' : 'runs'}
                  {#if controls.length > 0}· {comparedWith(controls, nameOf)}{/if}
                </span>
                <StatusPill
                  kind={round.open ? 'busy' : 'muted'}
                  label={round.open ? 'Still checking' : 'Done'}
                />
              </div>
              {#each verdicts as v (v.country)}
                <p class="mt-1 text-[13px]">
                  <span class="font-medium">{countryName(v.country, 'en')}:</span>
                  {v.text}
                </p>
              {/each}
              <ul class="mt-2 space-y-1.5">
                {#each round.runs as r (r.id)}
                  {@const tally = countryTally(r.results).filter(
                    (n) => !country || n.country === country,
                  )}
                  <li class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px]">
                    <span class="w-28 shrink-0 font-medium">
                      {PROBE_SOURCE_LABELS[r.source] ?? r.source}
                    </span>
                    <span class="text-muted-foreground">
                      {familyLabel(r.ipVersion)}{r.port ? `, port ${r.port}` : ''} ·
                      {PROBE_CHECK_LABELS[r.probeProtocol] ?? r.probeProtocol} ·
                      {PROBE_TRIGGER_LABELS[r.trigger] ?? r.trigger}
                    </span>
                    <StatusPill
                      kind={STATUS_KIND[r.status] ?? 'muted'}
                      label={PROBE_RUN_STATUS_LABELS[r.status] ?? r.status}
                      title={r.error ? probeFailureWords(r.error).sentence : undefined}
                    />
                    {#if r.error && probeFailureWords(r.error).label !== PROBE_RUN_STATUS_LABELS[r.status]}
                      <span class="text-muted-foreground">{probeFailureWords(r.error).label}</span>
                    {/if}
                    <span class="flex flex-wrap gap-x-3">
                      {#each tally as n (`${n.control ? 'c' : 'v'}:${n.country}`)}
                        <span class="tabular-nums">
                          {reachCountry(n.country, nameOf)}{n.control ? ', for comparison' : ''}
                          <span class={n.fail > 0 && n.ok === 0 ? 'text-destructive' : ''}>
                            {n.ok} ok, {n.fail} failing
                          </span>
                          {#if networkMix(n)}
                            <span class="text-muted-foreground">({networkMix(n)})</span>
                          {/if}
                        </span>
                      {/each}
                    </span>
                  </li>
                {/each}
              </ul>
            </li>
          {/each}
        </ol>
      {/if}
    </Card>
  </div>
{/if}
