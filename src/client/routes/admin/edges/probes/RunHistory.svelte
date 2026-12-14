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
  import { searchParam } from '@client/lib/urlState.svelte';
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
  import { comparedWith, reachCell, reachCountry, targetName } from './reachWords';

  interface Props {
    targetKey: string | null;
    addressHint?: string;
    evidence?: string;
    country?: string | null;
    onClose?: () => void;
  }
  let { targetKey, country = null, addressHint, evidence, onClose }: Props = $props();

  const qc = useQueryClient();
  const matrix = probeMatrixQuery();
  const history = probeHistoryQuery();
  const runs = probeRunsQuery(() => targetKey);
  const edgeId = $derived(targetKey?.startsWith('edge:') ? targetKey.slice(5) : null);
  const countries = edgeCountriesQuery({ enabled: () => edgeId !== null });
  const target = $derived(matrix.data?.targets.find((t) => t.key === targetKey) ?? null);
  const picked = searchParam('source');
  const source = $derived(Object.hasOwn(PROBE_SOURCE_LABELS, picked.value) ? picked.value : '');
  const options = $derived([
    ...new Set([
      ...(matrix.data?.sources.map((s) => s.source) ?? []),
      ...(runs.data?.runs.map((r) => r.source) ?? []),
      ...(source ? [source] : []),
    ]),
  ]);
  const result = $derived(target?.reachability.byCountry.find((c) => c.country === country));
  // Keep the state of the full round even if the selected source finished first.
  const rounds = $derived(
    groupRounds(runs.data?.runs ?? [])
      .map((round) => ({
        ...round,
        runs: round.runs.filter((run) => !source || source === run.source),
      }))
      .filter((round) => round.runs.length),
  );
  const address = $derived(target ? targetName(target) : (addressHint ?? targetKey));
  const sourceDown = $derived(matrix.data?.sources.some((s) => s.source === source && s.failing));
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
    const code = country;
    onClose?.();
    await tick();
    const cells = Array.from(document.querySelectorAll<HTMLElement>('[data-run-target]')).filter(
      (el) => el.dataset.runTarget === key,
    );
    const cell =
      cells.find((el) => el.dataset.runOpener === 'address') ??
      cells.find((el) => el.dataset.country === (code ?? '')) ??
      cells.find((el) => !el.dataset.country);
    cell?.focus();
  }

  const probeNow = createMutation(() => ({
    mutationFn: (key: string) => requestProbes([key]),
    onSuccess: () => invalidateProbes(qc),
  }));
</script>

{#if targetKey}
  <div id="run-history" tabindex="-1" class="scroll-mt-4 rounded-xl [overflow-wrap:anywhere]">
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
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div class="min-w-0">
            <h3 class="font-semibold">
              {country ? countryName(country, 'en') || country : 'All countries'} · {address}
            </h3>
            {#if evidence}<p class="mt-1 text-sm">Country evidence · {evidence}</p>{/if}
            {#if country && target}
              {@const verdict = reachCell(target, country)}
              <p class="mt-1 text-sm">
                Outside check · <strong>{verdict.label}</strong>
                {#if result}
                  · {result.okVantages} reached, {result.failVantages} failed · {relativeTime(
                    result.lastAt,
                  )}
                {/if}
              </p>
              {#if verdict.state === 'bad'}
                <p class="mt-1 text-[13px]">
                  The outside check failed. Compare the app check before concluding the address is
                  blocked.
                </p>
              {:else if verdict.state === 'none'}
                <p class="mt-1 text-[13px]">Insufficient evidence for an outside verdict.</p>
              {/if}
            {:else if matrix.data && !target}
              <p class="text-muted-foreground text-sm">
                This address is outside the current set of check targets.
              </p>
            {/if}
          </div>
          {#if options.length}
            <label class="flex max-w-full flex-wrap items-center gap-2 text-[13px]">
              Run source
              <select
                value={source}
                class="bg-background border-input min-h-11 max-w-full rounded-md border px-2 sm:min-h-9"
                onchange={(event) => (picked.value = event.currentTarget.value)}
              >
                <option value="">All sources</option>
                {#each options as id (id)}
                  <option value={id}>{PROBE_SOURCE_LABELS[id] ?? id}</option>
                {/each}
              </select>
            </label>
          {/if}
        </div>
        {#if sourceDown}<p class="text-warning mt-2 text-sm">
            This source is currently unavailable. Earlier runs are still shown.
          </p>{/if}
        {#if source}<p class="text-muted-foreground mt-1 text-xs">
            The source filter applies to runs only. Verdicts and bars include all sources.
          </p>{/if}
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
          {#if source}
            No recent runs from {PROBE_SOURCE_LABELS[source]}.
            <button
              class="text-primary min-h-11 font-medium underline"
              onclick={() => (picked.value = '')}
            >
              Show all sources
            </button>
          {:else}
            No runs yet. Use Probe now to request a check.
          {/if}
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
                    {#if country && !tally.length && r.status === 'finished'}
                      <span class="text-muted-foreground">
                        No answer from {countryName(country, 'en') || country}
                      </span>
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
