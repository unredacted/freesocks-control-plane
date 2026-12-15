<script lang="ts">
  // Scope changes here affect both actions and leave the underlying list intact.
  import { inPlace, placeName, portLines } from './lib/snisModel';
  import { nameOutcome, scopeName } from './lib/nameOutcome';
  import type { SnisReader } from './lib/snisReader.svelte';
  import { cn } from '@client/lib/utils';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { useQueryClient } from '@tanstack/svelte-query';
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
    sniPreferencesQuery,
  } from '@client/lib/sniPreferencesApi';
  import {
    MAX_SNI_PREFERENCES,
    SNI_PREFERENCE_EVERYWHERE as EVERYWHERE,
  } from '../../../../../shared/contracts/sniPreferences';
  import { transportName } from '@client/lib/transportName';
  import type { SniFamilyDetail } from '../../../../../shared/contracts/sni';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgesPaths } from '../lib/routes';
  import { drainLength } from '../simple/drainWords';
  import MoveNameDialog from './MoveNameDialog.svelte';
  import { preferLines } from './lib/huntWords';
  import { MOVE_WORDS, nameActionWords, strandedWords } from './lib/listWords';
  import {
    checkSentence,
    pageNames,
    countryTab,
    countryStates,
    historyLines,
    offNetworkChip,
    preferenceSavedWords,
    retireBody,
    siteSentence,
    withPreferred,
    withoutPreferred,
  } from './lib/sniPageWords';
  import {
    ago,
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
    read: SnisReader;
    country: string;
    listDetail?: SniFamilyDetail;
    saving?: boolean;
    onClose: () => void;
  }
  let { name, read, country, listDetail, saving = false, onClose }: Props = $props();

  const curated = $derived(read.curated);
  const detail = $derived(
    listDetail ?? read.details.details.find((d) => d.names.some((n) => n.name === name)),
  );
  const page = $derived(
    name && detail ? (pageNames([detail]).find((n) => n.row.name === name) ?? null) : null,
  );
  const ports = $derived(detail?.bindings ?? []);
  const checksFrom = $derived(detail?.vantage.enabled ? detail.vantage.countries : []);
  const loading = $derived(read.loading || (!page && read.details.pending));
  const unavailable = $derived(!page && (read.families.isError || read.details.error));
  const qc = useQueryClient();
  const uid = $props.id();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const edgeConfig = edgeConfigQuery();
  let drain = $derived(
    edgeConfig.data ? drainLength(edgeConfig.data.config.sniDrainMinutes) : 'the SNI drain time',
  );

  let row = $derived(page?.row ?? null);
  let where = $state<string>(EVERYWHERE);
  let returnName: string | null = null;
  let content = $state<HTMLDivElement>();
  $effect.pre(() => {
    if (name) {
      returnName = name;
      where = country;
    }
  });

  const prefs = sniPreferencesQuery(() => where);
  const preference = $derived(prefs.data?.names.find((n) => n.name === name));
  const preferFull = $derived(
    !preference && (prefs.data?.names.length ?? 0) >= MAX_SNI_PREFERENCES,
  );
  const outcome = $derived(nameOutcome(page, where, preference?.state));
  // Each transport of the list by itself: the pill names one step, these say where.
  const lines = $derived(page ? portLines(page.row) : []);
  const blocked = $derived(
    where !== EVERYWHERE &&
      (row?.blockedIn.includes(where) || preference?.state === 'blocked_there'),
  );
  const states = $derived(
    row
      ? countryStates(
          row,
          curated,
          new Map(
            read.orders.flatMap((order) =>
              order.names
                .filter((n) => n.name === name)
                .map((n) => [order.country, n.rank] as const),
            ),
          ),
        )
      : [],
  );
  const selected = $derived(states.find((s) => s.cc === where));
  const otherOrders = $derived(
    read.orders.filter(
      (order) => order.country !== where && order.names.some((n) => n.name === name),
    ),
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

  async function prefer(cc: string, on: boolean) {
    const n = name;
    if (!n || busy || saving) return;
    const r = await run(async () => {
      const now = await fetchSniPreferences(cc);
      const before = [...now.names].sort((a, b) => a.rank - b.rank).map((x) => x.name);
      // Full, and this name is not in it: the server would refuse the order.
      if (on && !before.includes(n) && before.length >= MAX_SNI_PREFERENCES)
        return { full: true as const };
      const after = on ? withPreferred(before, n) : withoutPreferred(before, n);
      qc.setQueryData(sniPreferenceKeys.country(cc), await putSniPreferences(cc, after));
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
    if (busy || saving) return;
    const r = await run(() => judgeNames(page.list.slug, [n], cc, state));
    if (r !== null)
      toast.success(
        state === 'blocked' ? `Blocked ${inPlace(cc)}.` : `Block removed ${inPlace(cc)}.`,
      );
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
  const SUMMARY =
    'flex min-h-12 cursor-pointer list-none items-center justify-between gap-2 p-3 font-semibold [&::-webkit-details-marker]:hidden';
  const ARROW = 'text-muted-foreground size-4 shrink-0 group-open:rotate-90';
</script>

{#snippet section(title: string)}
  <h3 class="font-display text-base font-bold">{title}</h3>
{/snippet}

<Sheet.Root
  open={name !== null}
  onOpenChange={(open) => {
    if (!open) onClose();
  }}
>
  <Sheet.Content
    side="right"
    class="gap-0 sm:max-w-[40rem] [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11 max-sm:[&_button]:whitespace-normal max-sm:[&_button]:h-auto [&_button]:max-w-full"
    onCloseAutoFocus={(event) => {
      // A block or preference can move the row to a different table.
      const target = Array.from(
        document.querySelectorAll<HTMLButtonElement>('[data-sni-name]'),
      ).find((el) => el.dataset.sniName === returnName);
      if (target) {
        event.preventDefault();
        target.focus({ preventScroll: true });
        target.scrollIntoView({ block: 'nearest' });
      }
    }}
  >
    <Sheet.Header class="shrink-0 gap-1 border-b px-4 py-3 sm:px-5">
      <Sheet.Title class="font-display pe-10 text-xl font-bold leading-tight">
        {name ?? 'SNI'}
      </Sheet.Title>
      {#if page}
        <Sheet.Description class="text-xs">
          List: {page.list.label} · {page.list.router ? 'Default site' : 'Cover site'}
          {page.list.cover}
          {page.list.network ? ` · ${page.list.network}` : ''}
        </Sheet.Description>
      {:else}
        <Sheet.Description class="sr-only">Name delivery and preferences</Sheet.Description>
      {/if}
      <div class="mt-1 flex items-center gap-3 text-sm">
        <Label for={`${uid}-country`}>Country</Label>
        <select
          id={`${uid}-country`}
          class="border-input bg-background min-h-11 min-w-0 max-w-full rounded-md border px-2 font-medium sm:min-h-9"
          bind:value={where}
          disabled={busy || loading || read.config.isError}
          onchange={() => content?.scrollTo?.(0, 0)}
        >
          {#each read.tabs as cc (cc)}<option value={cc}>{scopeName(cc)}</option>{/each}
        </select>
      </div>
    </Sheet.Header>
    <div bind:this={content} class="min-h-0 flex-1 space-y-4 overflow-y-auto p-4 text-sm sm:p-5">
      {#if loading}
        <p role="status">Checking availability…</p>
      {:else if unavailable || read.config.isError}
        <p role="alert">Could not verify the country or list. Retry before changing preferences.</p>
        <Button
          variant="outline"
          onclick={() => {
            read.retryDetails();
            if (read.families.isError) void read.families.refetch();
            if (read.config.isError) void read.config.refetch();
          }}
        >
          Retry
        </Button>
      {:else}
        <section
          aria-label="Availability"
          class={cn(
            'rounded-xl border p-3.5',
            outcome.tone === 'unavailable'
              ? 'border-destructive/30 bg-destructive/5'
              : outcome.tone === 'waiting'
                ? 'border-warning/30 bg-warning-soft'
                : 'border-primary/25 bg-primary/5',
          )}
        >
          <div aria-live="polite">
            <h3
              class={cn(
                'font-display text-base font-bold',
                outcome.tone === 'unavailable'
                  ? 'text-destructive'
                  : outcome.tone === 'available' && 'text-primary',
              )}
            >
              {outcome.title}
            </h3>
            <p class="mt-1">{outcome.reason}</p>
          </div>
          {#if page && outcome.next === 'move'}
            <Button class="mt-2" size="sm" disabled={busy} onclick={() => (moveOpen = true)}>
              {MOVE_WORDS.find}
            </Button>
          {:else if page && outcome.next === 'check'}
            <Button class="mt-2" size="sm" disabled={busy} onclick={() => act('recheck')}>
              Check again
            </Button>
          {:else if page && outcome.next === 'list' && listDetail}
            <Button class="mt-2" size="sm" onclick={onClose}>Return to list</Button>
          {:else if page && outcome.next === 'list' && !listDetail}
            <Button
              class="mt-2 whitespace-normal max-sm:min-h-11"
              size="sm"
              href={edgesPaths.family(page.list.slug)}
            >
              Review list
            </Button>
          {:else if !page}
            <Button class="mt-2 max-sm:min-h-11" size="sm" href={edgesPaths.sniLists()}>
              Review SNI lists
            </Button>
          {/if}
        </section>

        {#if row && page}
          <section class="space-y-2">
            {@render section('Delivery')}
            <div class="bg-card divide-y rounded-xl border">
              <div class="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 p-3">
                <div class="min-w-0">
                  <p class="font-semibold">
                    {ports.length === 1
                      ? `${ports[0]!.backendSlug || 'Missing backend'} · ${transportName(ports[0]!.inboundTag)}`
                      : ports.length
                        ? `${ports.length} transports`
                        : 'No transports'}
                  </p>
                  <p class="text-muted-foreground text-xs">
                    {row.delivery.inUseOn} of {row.delivery.nodes}
                    {row.delivery.nodes === 1 ? 'node' : 'nodes'} delivering · all countries
                  </p>
                </div>
                {#if !listDetail && outcome.next !== 'list'}
                  <Link
                    href={edgesPaths.family(page.list.slug)}
                    class="text-primary inline-flex min-h-9 items-center text-xs font-semibold hover:underline max-sm:min-h-11"
                  >
                    Open {page.list.label}
                  </Link>
                {/if}
              </div>
              {#if lines.length > 1 || lines.some((l) => l.tone !== 'ok')}
                <ul class="divide-y" aria-label="Transports">
                  {#each lines as l (l.key)}
                    <li class="px-3 py-2">
                      <span class="block font-medium">
                        {l.backendSlug || 'Missing backend'}
                        <span class="text-muted-foreground font-normal">
                          · {transportName(l.tag)}
                        </span>
                      </span>
                      <span
                        class={cn(
                          'block text-xs',
                          l.tone === 'wait'
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-muted-foreground',
                        )}
                      >
                        {l.text}
                      </span>
                    </li>
                  {/each}
                </ul>
              {/if}
              <details class="group">
                <summary class={SUMMARY}>
                  <span>
                    Certificate check
                    <span class="text-muted-foreground block text-xs font-normal">
                      {row.checkedAt ? `Checked ${ago(row.checkedAt)}` : 'No check recorded'}
                    </span>
                  </span><ChevronRight class={ARROW} />
                </summary>
                <div class="space-y-2 px-3 pb-3">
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

                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    onclick={() => act('recheck')}
                  >
                    Check again
                  </Button>
                </div>
              </details>
            </div>
          </section>
        {/if}

        <section class="space-y-2" aria-label="Country preferences">
          {@render section('Preferences')}
          <div class="bg-card divide-y rounded-xl border">
            <div class="space-y-2 p-3">
              <p class="font-semibold">
                {scopeName(where)}
                {#if preference}<span class="text-muted-foreground ms-1 text-xs font-medium">
                    Preferred · #{preference.rank}
                  </span>{/if}
              </p>
              {#if selected}
                <p class="text-muted-foreground text-xs">
                  {#if row?.operatorProvenIn.includes(where) && !blocked}
                    Marked working by you
                  {:else if selected.tone === 'none'}
                    No country mark
                  {:else}
                    {selected.word}{selected.by ? ` by ${selected.by.toLowerCase()}` : ''}
                  {/if}
                </p>
              {:else if where === EVERYWHERE && row}
                <p class="text-muted-foreground text-xs">
                  Fallback order only. Choose a country to block this name.
                </p>
              {/if}
              {#if prefs.isError}
                <p role="alert">
                  Could not read this order. <Button
                    size="sm"
                    variant="outline"
                    onclick={() => prefs.refetch()}
                  >
                    Retry
                  </Button>
                </p>
              {:else if prefs.isPending}
                <p role="status">Reading this order…</p>
              {:else if preferFull}
                <p class="text-muted-foreground text-xs">{fullWords(where)}</p>
              {:else if outcome.tone !== 'available' && (preference || page) && !outcome.retained}
                <p class="text-sm font-medium">
                  {preference
                    ? 'Rank saved · currently ineffective'
                    : 'Prefer saves a rank for later. It cannot override this restriction.'}
                </p>
              {/if}
              <div class="flex flex-wrap gap-2">
                {#if preference || page}
                  <Button
                    variant={preference || outcome.tone !== 'available' ? 'outline' : 'default'}
                    size="sm"
                    aria-disabled={busy}
                    disabled={saving || !prefs.isSuccess || preferFull}
                    onclick={() => prefer(where, !preference)}
                  >
                    {preference ? 'Stop preferring' : `Prefer ${inPlace(where)}`}
                  </Button>
                {/if}
                {#if row && where !== EVERYWHERE}
                  <Button
                    variant="outline"
                    size="sm"
                    aria-disabled={busy}
                    disabled={saving}
                    onclick={() => judge(where, blocked ? 'unknown' : 'blocked')}
                  >
                    {`${blocked ? 'Unblock' : 'Block'} ${inPlace(where)}`}
                  </Button>
                {/if}
              </div>
              <p class="text-muted-foreground text-xs">
                Changes save immediately for {scopeName(where)}.
              </p>
            </div>
            {#if row && states.length}
              <details class="group">
                <summary class={SUMMARY}>
                  <span>
                    Other countries and checks
                    <span class="text-muted-foreground block text-xs font-normal">
                      {otherOrders.length
                        ? `Also preferred in ${otherOrders.map((v) => scopeName(v.country)).join(', ')}`
                        : 'Compare marks and preferences'}
                    </span>
                  </span><ChevronRight class={ARROW} />
                </summary>
                <div class="space-y-2 px-3 pb-3">
                  {#if where !== EVERYWHERE}
                    {@const fallback = read.orders
                      .find((o) => o.country === EVERYWHERE)
                      ?.names.find((n) => n.name === name)}
                    {#if fallback}<p>Everywhere · preferred, number {fallback.rank}</p>{/if}
                  {/if}
                  <ul class="divide-y rounded-md border">
                    {#each states as s (s.cc)}
                      {@const v = row.vantage.find((x) => x.country === s.cc)}
                      {@const said = v ? vantageSuggestionWords(v) : null}
                      <li class={s.cc === where ? 'bg-primary/5 px-2.5 py-1.5' : 'px-2.5 py-1.5'}>
                        <p class="flex flex-wrap items-baseline gap-x-2">
                          <span class="font-medium">{placeName(s.cc)}</span>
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
                  {#each preferLines(row) as line (line.text)}
                    <p
                      class={line.doubt
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-muted-foreground'}
                    >
                      {line.text}
                    </p>
                  {/each}
                </div>
              </details>
            {/if}
          </div>
        </section>
        {#if row && page}
          <details class="bg-card group rounded-xl border">
            <summary class={SUMMARY}>
              History and list actions <ChevronRight class={ARROW} />
            </summary>
            <div class="space-y-3 px-3 pb-3">
              {#if history.length}
                <ul class="text-muted-foreground space-y-1">
                  {#each history as line (line)}<li>{line}</li>{/each}
                </ul>
              {/if}
              {#if ports.length}
                <p class="font-medium">Transports using {page.list.label}</p>
                <ul class="text-muted-foreground space-y-1">
                  {#each ports as b (b.id)}<li>
                      {transportName(b.inboundTag)} · {b.backendSlug}
                    </li>{/each}
                </ul>
              {/if}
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
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onclick={() => (moveOpen = true)}
                    >
                      {stranded ? MOVE_WORDS.find : 'Move to another list'}
                    </Button>
                  </div>
                {/if}

                <div class="flex flex-wrap gap-2">
                  {#if row.status === 'retired'}
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onclick={() => act('reactivate')}
                    >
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
                    <Button
                      variant="outline"
                      class="text-destructive"
                      size="sm"
                      disabled={busy}
                      onclick={() => (burnOpen = true)}
                    >
                      Block everywhere permanently
                    </Button>
                  {/if}
                </div>
              </section>
            </div>
          </details>
        {/if}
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
