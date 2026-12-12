<script lang="ts">
  /**
   * One SNI in a right-hand sheet, opened from its line on the SNIs page:
   * where it stands, its checks against the cover site, what is known about it
   * in each censored country (who said so, and the checks' evidence), the
   * ports and nodes that carry it, its history, then the actions: Prefer in,
   * Block in, Allow off-network, Move to another list (MoveNameDialog, which
   * also finds a list whose cover site serves it), Retire and Burn. A name
   * marked as working that no member gets says so (strandedWords).
   *
   * Wording: ./lib/sniPageWords.ts (pure, unit-tested).
   *
   * Props:
   *   name        the open SNI; null = closed
   *   page        its row and list (null: no list holds it, e.g. a preferred name now gone)
   *   country     the country bar's choice (`*` for Everywhere)
   *   curated     the censored countries
   *   rank        its place in the current country's order (null: not preferred here)
   *   preferState the order's state for it here, when preferred
   *   ports       its list's ports
   *   checksFrom  countries its list's checks from inside run from
   *   onClose
   */
  import { placeName } from './lib/snisModel';
  import { createQueries, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import * as Sheet from '@client/components/ui/sheet';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { edgeConfigQuery } from '@client/lib/edgesApi';
  import {
    actOnNames,
    applyVantage,
    checkNamesFrom,
    invalidateSni,
    judgeNames,
    useNamesAnyway,
    type NameAction,
  } from '@client/lib/sniApi';
  import {
    fetchSniPreferences,
    invalidateSniPreferences,
    putSniPreferences,
    sniPreferenceKeys,
  } from '@client/lib/sniPreferencesApi';
  import {
    MAX_SNI_PREFERENCES,
    SNI_PREFERENCE_EVERYWHERE as EVERYWHERE,
    type SniPreferenceState as PreferenceState,
  } from '../../../../../shared/contracts/sniPreferences';
  import { transportName } from '@client/lib/transportName';
  import type { SniBinding } from '../../../../../shared/contracts/sni';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgesPaths } from '../lib/routes';
  import { drainLength } from '../simple/drainWords';
  import StatusDot from '../simple/StatusDot.svelte';
  import MoveNameDialog from './MoveNameDialog.svelte';
  import { preferLines } from './lib/huntWords';
  import { MOVE_WORDS, nameActionWords, strandedWords } from './lib/listWords';
  import {
    PREFERENCE_STATE_WORDS,
    checkSentence,
    countryTab,
    countryStates,
    deliverySentence,
    deliveryStatus,
    historyLines,
    notUsableReason,
    notUsableSentence,
    offNetworkChip,
    preferenceSavedWords,
    retireBody,
    siteSentence,
    whereWords,
    withPreferred,
    withoutPreferred,
    type PageName,
  } from './lib/sniPageWords';
  import {
    OFF_NETWORK_WORDS,
    offersUseAnyway,
    sniErrorWords,
    useAnywayDoneWords,
    vantageAppliedWords,
    vantageRequestedWords,
    vantageSuggestionWords,
  } from './lib/words';

  interface Props {
    name: string | null;
    page: PageName | null;
    country: string;
    curated: readonly string[];
    rank?: number | null;
    preferState?: PreferenceState | null;
    ports?: readonly SniBinding[];
    /** Countries the checks from inside run from for its list (empty: off). */
    checksFrom?: readonly string[];
    onClose: () => void;
  }
  let {
    name,
    page,
    country,
    curated,
    rank = null,
    preferState = null,
    ports = [],
    checksFrom = [],
    onClose,
  }: Props = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const SELECT = 'border-border bg-background min-h-9 rounded-md border px-2 py-1.5 text-sm';
  const edgeConfig = edgeConfigQuery();
  let drain = $derived(
    edgeConfig.data ? drainLength(edgeConfig.data.config.sniDrainMinutes) : 'the SNI drain time',
  );

  let row = $derived(page?.row ?? null);
  let reason = $derived(page ? notUsableReason(page, country) : null);
  let status = $derived(row ? deliveryStatus(row) : null);
  // Every country's order (and Everywhere's), for its rank in each and the cap.
  let orderCountries = $derived(name ? [EVERYWHERE, ...curated] : []);
  const orders = createQueries(() => ({
    queries: orderCountries.map((cc) => ({
      queryKey: sniPreferenceKeys.country(cc),
      queryFn: () => fetchSniPreferences(cc),
      staleTime: 30_000,
    })),
    combine: (results) =>
      Object.fromEntries(
        results.flatMap((r) =>
          r.data
            ? [
                [
                  r.data.country,
                  [...r.data.names].sort((a, b) => a.rank - b.rank).map((x) => x.name),
                ],
              ]
            : [],
        ),
      ) as Record<string, string[]>,
  }));
  const rankIn = (cc: string): number | null => {
    const at = name ? (orders[cc]?.indexOf(name) ?? -1) : -1;
    return at >= 0 ? at + 1 : null;
  };
  let states = $derived(
    row
      ? countryStates(
          row,
          curated,
          new Map(curated.flatMap((cc) => (rankIn(cc) !== null ? [[cc, rankIn(cc)!]] : []))),
        )
      : [],
  );
  let history = $derived(row ? historyLines(row) : []);
  let offChip = $derived(row ? offNetworkChip(row) : null);
  let site = $derived(row ? siteSentence(row) : null);

  let busy = $state(false);
  async function run<T>(work: () => Promise<T>): Promise<T | null> {
    busy = true;
    try {
      return await work();
    } catch (e) {
      toast.error(sniErrorWords(codeOf(e)));
      return null;
    } finally {
      busy = false;
      invalidateSni(qc);
      // A block, retire or burn moves a preferred name's state too.
      invalidateSniPreferences(qc);
    }
  }

  // --- the country choices: the bar's country first --------------------------------------------
  let where = $state('');
  let preferWhere = $state<string>(EVERYWHERE);
  $effect.pre(() => {
    // A new name or a new country tab starts from the bar's country again.
    void name;
    preferWhere = country;
    where = country === EVERYWHERE ? (curated[0] ?? EVERYWHERE) : country;
  });

  // The chosen country's order is full and this name is not in it.
  let preferFull = $derived(
    (orders[preferWhere]?.length ?? 0) >= MAX_SNI_PREFERENCES && rankIn(preferWhere) === null,
  );

  async function prefer(cc: string, on: boolean) {
    const n = name;
    if (!n) return;
    const r = await run(async () => {
      const now = await fetchSniPreferences(cc);
      const before = [...now.names].sort((a, b) => a.rank - b.rank).map((x) => x.name);
      // Full, and this name is not in it: the server would refuse the order.
      if (on && !before.includes(n) && before.length >= MAX_SNI_PREFERENCES)
        return { full: true as const };
      const after = on ? withPreferred(before, n) : withoutPreferred(before, n);
      await putSniPreferences(cc, after);
      return { words: preferenceSavedWords(cc, before, after) };
    });
    if (r && 'full' in r) toast.error(fullWords(cc));
    else if (r) toast.success(r.words);
  }
  const fullWords = (cc: string) =>
    `The order for ${countryTab(cc)} is full (${MAX_SNI_PREFERENCES}). Take one out first.`;

  async function applyChecks(cc: string) {
    const n = name;
    if (!n || !page) return;
    const r = await run(() => applyVantage(page.list.slug, [n], cc));
    if (r) toast.success(vantageAppliedWords(r));
  }
  async function checkFrom(cc: string) {
    const n = name;
    if (!n || !page) return;
    const r = await run(() => checkNamesFrom(page.list.slug, [n], cc));
    if (r) toast.success(vantageRequestedWords(r));
  }

  async function judge(cc: string, state: 'blocked' | 'unknown') {
    const n = name;
    if (!n || !page) return;
    const r = await run(() => judgeNames(page.list.slug, [n], cc, state));
    if (r !== null)
      toast.success(state === 'blocked' ? `Blocked in ${cc}: ${n}.` : `No longer marked in ${cc}.`);
  }

  let retireOpen = $state(false);
  let burnOpen = $state(false);
  async function act(action: NameAction) {
    const n = name;
    if (!n || !page) return;
    const r = await run(() => actOnNames(page.list.slug, action, [n]));
    if (r === null) return;
    const words = nameActionWords(action, r as Parameters<typeof nameActionWords>[1]);
    if (words.includes('busy')) toast.warning(words);
    else toast.success(words);
  }

  // --- off-network ---------------------------------------------------------------------------
  let offOpen = $state(false);
  let offOn = $state(true);
  let offReason = $state('');
  async function setOffNetwork() {
    const n = name;
    if (!n || !page) return;
    const on = offOn;
    const why = offReason.trim();
    offOpen = false;
    const r = await run(() => useNamesAnyway(page.list.slug, [n], on, on ? why : undefined));
    if (r) toast.success(useAnywayDoneWords(on, (r as { count: number }).count));
  }

  // --- moving it -----------------------------------------------------------------------------
  let moveOpen = $state(false);
  let stranded = $derived(row ? strandedWords(row) : null);
</script>

{#snippet section(title: string)}
  <h3 class="text-sm font-semibold">{title}</h3>
{/snippet}

<Sheet.Root
  open={name !== null}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  <Sheet.Content
    side="right"
    class="gap-0 sm:max-w-xl [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11 max-sm:[&_select]:min-h-11 max-sm:[&_button]:whitespace-normal max-sm:[&_button]:h-auto [&_select]:max-w-full [&_button]:max-w-full"
  >
    <Sheet.Header class="border-b pe-12">
      <Sheet.Title class="font-mono break-all">{name ?? 'SNI'}</Sheet.Title>
      <Sheet.Description>
        {#if page?.list.router}
          On the list {page.list.label}: each SNI is covered by its own site, and SNIs off the list
          by {page.list.cover}.
        {:else if page}
          On the list {page.list.label}, cover site {page.list.cover}{page.list.network
            ? `, on ${page.list.network}`
            : ''}.
        {:else}
          No SNI list holds this name now.
        {/if}
      </Sheet.Description>
    </Sheet.Header>

    <div class="flex-1 space-y-4 overflow-y-auto p-4 text-sm">
      <section class="space-y-1" aria-label="Where it stands">
        {#if rank !== null && preferState}
          <p class="font-medium">Preferred {whereWords(country)}, number {rank}.</p>
          {#if preferState !== 'active'}<p>{PREFERENCE_STATE_WORDS[preferState]}</p>{/if}
        {/if}
        {#if page && reason}
          <p class="flex items-start gap-2">
            <StatusDot dot="red" class="mt-1.5" />
            <span>
              {notUsableSentence(reason, page, country)}
            </span>
          </p>
        {:else if row && status && (!preferState || preferState === 'active')}
          <p class="flex items-start gap-2">
            <StatusDot dot={status.dot} class="mt-1.5" />
            <span>{deliverySentence(row)}</span>
          </p>
        {/if}
        {#if stranded}
          <p class="text-amber-700 dark:text-amber-400">{stranded}</p>
        {/if}
      </section>

      {#if row && page}
        <section class="space-y-1.5">
          {@render section('Transports using this list')}
          {#if ports.length === 0}
            <p class="text-muted-foreground">No transport uses this list yet.</p>
          {:else}
            <ul class="space-y-1">
              {#each ports as b (b.id)}
                <li>
                  {transportName(b.inboundTag)}
                  <span class="text-muted-foreground">on {b.backendSlug}</span>
                </li>
              {/each}
            </ul>
            <p class="text-muted-foreground">
              {row.delivery.nodes === 0
                ? 'No node on these transports is fronted yet.'
                : `Across all countries, members get this name on ${row.delivery.inUseOn} of ${row.delivery.nodes} ${row.delivery.nodes === 1 ? 'node' : 'nodes'}.`}
            </p>
          {/if}
          <Link
            href={edgesPaths.family(page.list.slug)}
            class="text-primary inline-flex items-center max-sm:min-h-11 text-sm underline underline-offset-4"
          >
            Open {page.list.label}
          </Link>
        </section>
      {/if}
      <section class="space-y-3 bg-card rounded-lg border p-3" aria-label="Country preferences">
        {@render section('Country preferences')}
        <p class="text-muted-foreground text-xs">
          Changes save immediately. A block takes priority over any preference in that country.
        </p>
        {#if curated.length > 0 || country === EVERYWHERE}
          <div class="flex flex-wrap items-center gap-2">
            <label class="sr-only" for={`${uid}-prefer`}>Country to prefer it in</label>
            <select id={`${uid}-prefer`} bind:value={preferWhere} class={SELECT}>
              <option value={EVERYWHERE}>Everywhere</option>
              {#each curated as cc (cc)}<option value={cc}>{placeName(cc)}</option>{/each}
            </select>
            {#if rankIn(preferWhere) !== null}
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onclick={() => prefer(preferWhere, false)}
              >
                Stop preferring
              </Button>
            {:else}
              <Button
                variant="default"
                size="sm"
                disabled={busy || !name || preferFull}
                onclick={() => prefer(preferWhere, true)}
              >
                Prefer {whereWords(preferWhere)}
              </Button>
            {/if}
            {#if preferFull}
              <p class="text-muted-foreground basis-full text-xs">{fullWords(preferWhere)}</p>
            {/if}
          </div>
        {/if}

        {#if row && page}
          {#if curated.length > 0}
            <div class="flex flex-wrap items-center gap-2">
              <label class="sr-only" for={`${uid}-block`}>Country to block it in</label>
              <select id={`${uid}-block`} bind:value={where} class={SELECT}>
                {#each curated as cc (cc)}<option value={cc}>{placeName(cc)}</option>{/each}
              </select>
              {#if row.blockedIn.includes(where)}
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onclick={() => judge(where, 'unknown')}
                >
                  Unblock in {where}
                </Button>
              {:else}
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onclick={() => judge(where, 'blocked')}
                >
                  Block in {where}
                </Button>
              {/if}
            </div>
          {/if}
        {/if}
      </section>
      {#if row && page}
        <section class="space-y-1.5">
          {@render section('Checks')}
          <p>{checkSentence(row)}</p>
          {#if site}
            <!-- A router list's SNI: off-network is per front, by its own site's network. -->
            <p class={offChip ? 'text-amber-700 dark:text-amber-400' : ''}>{site}</p>
            {#if row.useAnyway}
              <p class="text-amber-700 dark:text-amber-400">
                Allowed off-network by {row.useAnyway.by ?? 'an admin'}{row.useAnyway.reason
                  ? `, "${row.useAnyway.reason}"`
                  : ''}. Its own checks still apply.
              </p>
            {/if}
            {#if row.useAnyway || offersUseAnyway(row)}
              <div>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onclick={() => {
                    offOn = !row.useAnyway;
                    offReason = '';
                    offOpen = true;
                  }}
                >
                  {row.useAnyway ? OFF_NETWORK_WORDS.stop : OFF_NETWORK_WORDS.allow}
                </Button>
              </div>
            {/if}
          {:else if offChip && row.useAnyway}
            <!-- Not allowed: the check's own sentence above says it already. -->
            <p class="text-amber-700 dark:text-amber-400">
              {offChip}: allowed by {row.useAnyway.by ?? 'an admin'}{row.useAnyway.reason
                ? `, "${row.useAnyway.reason}"`
                : ''}. The other checks still apply.
            </p>
          {/if}
        </section>

        <section class="space-y-1.5">
          {@render section('By country')}
          {#if states.length === 0}
            <p class="text-muted-foreground">No censored country is on the list yet.</p>
          {:else}
            <ul class="divide-y rounded-md border">
              {#each states as s (s.cc)}
                {@const v = row.vantage.find((x) => x.country === s.cc)}
                {@const said = v ? vantageSuggestionWords(v) : null}
                <li class={s.cc === country ? 'bg-primary/5 px-2.5 py-1.5' : 'px-2.5 py-1.5'}>
                  <p class="flex flex-wrap items-baseline gap-x-2">
                    <span class="w-7 font-medium">{s.cc}</span>
                    <span
                      class={s.tone === 'blocked'
                        ? 'text-destructive'
                        : s.tone === 'works'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : s.tone === 'suspect'
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-muted-foreground'}
                    >
                      {s.word}
                    </span>
                    {#if s.by}<span class="text-muted-foreground text-xs">
                        by {s.by.toLowerCase()}
                      </span>{/if}
                    {#if s.rank !== null}
                      <span class="text-muted-foreground text-xs">
                        · preferred, number {s.rank}
                      </span>
                    {/if}
                  </p>
                  {#each s.evidence as line (line)}
                    <p class="text-muted-foreground text-xs">{line}</p>
                  {/each}
                  {#if said}<p class="text-muted-foreground text-xs">{said}</p>{/if}
                  {#if (v && (v.decision === 'suggest' || v.decision === 'conflict')) || checksFrom.includes(s.cc)}
                    <p class="flex flex-wrap gap-x-3">
                      {#if v && (v.decision === 'suggest' || v.decision === 'conflict')}
                        <Button
                          variant="link"
                          size="sm"
                          class="h-auto p-0 text-xs"
                          disabled={busy}
                          onclick={() => applyChecks(s.cc)}
                        >
                          {v.decision === 'conflict'
                            ? v.provenance === 'list'
                              ? 'Use the list instead'
                              : 'Use the checks instead'
                            : 'Apply what the checks suggest'}
                        </Button>
                      {/if}
                      {#if checksFrom.includes(s.cc)}
                        <Button
                          variant="link"
                          size="sm"
                          class="h-auto p-0 text-xs"
                          disabled={busy}
                          onclick={() => checkFrom(s.cc)}
                        >
                          Check from there now
                        </Button>
                      {/if}
                    </p>
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
          {#each preferLines(row) as line (line.text)}
            <p class={line.doubt ? 'text-amber-700 dark:text-amber-400' : 'text-muted-foreground'}>
              {line.text}
            </p>
          {/each}
        </section>

        {#if history.length > 0}
          <section class="space-y-1.5">
            {@render section('History')}
            <ul class="text-muted-foreground space-y-0.5">
              {#each history as line (line)}<li>{line}</li>{/each}
            </ul>
          </section>
        {/if}
      {/if}

      {#if row && page}
        <section class="space-y-3 border-t pt-4" aria-label="List actions">
          {@render section('List actions')}
          <p class="text-muted-foreground text-xs">
            These changes apply across countries on {page.list.label}.
          </p>
          <!-- A router list's SNI has it under its checks, beside where its own site lives. -->
          {#if !row.site && (row.useAnyway || offersUseAnyway(row))}
            <div>
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onclick={() => {
                  offOn = !row.useAnyway;
                  offReason = '';
                  offOpen = true;
                }}
              >
                {row.useAnyway ? OFF_NETWORK_WORDS.stop : OFF_NETWORK_WORDS.allow}
              </Button>
            </div>
          {/if}

          {#if row.status !== 'burned'}
            <div>
              <Button variant="outline" size="sm" disabled={busy} onclick={() => (moveOpen = true)}>
                {stranded ? MOVE_WORDS.find : 'Move to another list'}
              </Button>
            </div>
          {/if}

          <div class="flex flex-wrap gap-2">
            {#if row.status === 'retired'}
              <Button variant="outline" size="sm" disabled={busy} onclick={() => act('reactivate')}>
                Bring back
              </Button>
            {:else if row.status !== 'burned'}
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onclick={() => (retireOpen = true)}
              >
                Retire
              </Button>
            {/if}
            {#if row.status !== 'burned'}
              <Button variant="outline" size="sm" disabled={busy} onclick={() => (burnOpen = true)}>
                Block everywhere permanently
              </Button>
            {/if}
            <Button variant="ghost" size="sm" disabled={busy} onclick={() => act('recheck')}>
              Check again
            </Button>
          </div>
        </section>
      {/if}
    </div>
  </Sheet.Content>
</Sheet.Root>

<ConfirmDialog
  bind:open={retireOpen}
  title={`Retire ${name ?? 'this SNI'}?`}
  body={retireBody(drain)}
  confirmLabel="Retire"
  danger
  onConfirm={() => {
    retireOpen = false;
    void act('retire');
  }}
/>
<ConfirmDialog
  bind:open={burnOpen}
  title={`Permanently block ${name ?? 'this SNI'}?`}
  body="This name leaves every member's list immediately. No list can ever use it again."
  typed="burn"
  confirmLabel="Block permanently"
  danger
  onConfirm={() => {
    burnOpen = false;
    void act('burn');
  }}
/>
<ConfirmDialog
  bind:open={offOpen}
  title={offOn ? OFF_NETWORK_WORDS.askTitle : OFF_NETWORK_WORDS.stopTitle}
  body={row?.site
    ? offOn
      ? OFF_NETWORK_WORDS.routerAskBody
      : OFF_NETWORK_WORDS.routerStopBody
    : offOn
      ? OFF_NETWORK_WORDS.askBody
      : OFF_NETWORK_WORDS.stopBody}
  confirmLabel={offOn ? OFF_NETWORK_WORDS.allow : OFF_NETWORK_WORDS.stop}
  danger={!offOn}
  onConfirm={setOffNetwork}
>
  {#if offOn}
    <div class="space-y-1">
      <Label for={`${uid}-off-reason`}>Reason (optional)</Label>
      <Input
        id={`${uid}-off-reason`}
        bind:value={offReason}
        maxlength={300}
        placeholder="Works from inside the country"
      />
    </div>
  {/if}
</ConfirmDialog>
{#if page && name}
  <MoveNameDialog bind:open={moveOpen} slug={page.list.slug} names={[name]} />
{/if}
