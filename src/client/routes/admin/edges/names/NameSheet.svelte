<script lang="ts">
  /**
   * One SNI in a right-hand sheet, opened from its line on the SNIs page:
   * where it stands, its checks against the cover site, what is known about it
   * in each censored country (who said so, and the checks' evidence), the
   * ports and nodes that carry it, its history, then the actions: Prefer in,
   * Block in, Allow off-network, Move to another list (or find one that
   * serves it), Retire and Burn.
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
   *   lists       every list, for Move
   *   onClose
   */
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
    invalidateSni,
    judgeNames,
    useNamesAnyway,
    type NameAction,
  } from '@client/lib/sniApi';
  import {
    EVERYWHERE,
    fetchPreferences,
    findListFor,
    moveNames,
    putPreferences,
    type PreferenceState,
    type SniFindList,
  } from '@client/lib/sniPageApi';
  import { transportName } from '@client/lib/transportName';
  import type { SniBinding } from '../../../../../shared/contracts/sni';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgesPaths } from '../lib/routes';
  import { drainLength } from '../simple/drainWords';
  import StatusDot from '../simple/StatusDot.svelte';
  import { nameActionWords } from './lib/listWords';
  import {
    PREFERENCE_STATE_WORDS,
    checkSentence,
    countryStates,
    countryTab,
    deliverySentence,
    deliveryStatus,
    historyLines,
    notUsableReason,
    notUsableSentence,
    offNetworkChip,
    preferenceSavedWords,
    retireBody,
    whereWords,
    withPreferred,
    withoutPreferred,
    type PageName,
  } from './lib/sniPageWords';
  import { offersUseAnyway, sniErrorWords, useAnywayDoneWords } from './lib/words';

  interface Props {
    name: string | null;
    page: PageName | null;
    country: string;
    curated: readonly string[];
    rank?: number | null;
    preferState?: PreferenceState | null;
    ports?: readonly SniBinding[];
    lists?: readonly { slug: string; label: string }[];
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
    lists = [],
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
  let states = $derived(
    row
      ? countryStates(
          row,
          curated,
          new Map(rank !== null && country !== EVERYWHERE ? [[country, rank]] : []),
        )
      : [],
  );
  let history = $derived(row ? historyLines(row) : []);
  let offChip = $derived(row ? offNetworkChip(row) : null);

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

  async function prefer(cc: string, on: boolean) {
    const n = name;
    if (!n) return;
    const r = await run(async () => {
      const now = await fetchPreferences(cc);
      const before = [...now.names].sort((a, b) => a.rank - b.rank).map((x) => x.name);
      const after = on ? withPreferred(before, n) : withoutPreferred(before, n);
      await putPreferences(cc, after);
      return preferenceSavedWords(cc, before, after);
    });
    if (r) toast.success(r);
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
  let moveTo = $state('');
  let found = $state<SniFindList | null>(null);
  let others = $derived(lists.filter((l) => l.slug !== page?.list.slug));
  async function findList() {
    const n = name;
    if (!n) return;
    found = await run(() => findListFor(n));
    const first = found?.lists.find((l) => l.ok && !l.holds);
    if (first) moveTo = first.slug;
  }
  async function move() {
    const n = name;
    if (!n || !page || !moveTo) return;
    const to = lists.find((l) => l.slug === moveTo);
    const r = await run(() => moveNames(page.list.slug, [n], moveTo));
    if (r?.count)
      toast.success(
        `Moved to ${to?.label ?? moveTo}. It is checked there before it is offered, and drains here.`,
      );
    else if (r) toast.warning('Not moved: a burned SNI stays where it is.');
  }
  $effect(() => {
    void name;
    found = null;
    moveTo = '';
  });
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
  <Sheet.Content side="right" class="gap-0 sm:max-w-xl">
    <Sheet.Header class="border-b">
      <Sheet.Title class="font-mono break-all">{name ?? 'SNI'}</Sheet.Title>
      <Sheet.Description>
        {#if page}
          On the list {page.list.label}, cover site {page.list.cover}{page.list.network
            ? `, on ${page.list.network}`
            : ''}.
        {:else}
          No SNI list holds this name now.
        {/if}
      </Sheet.Description>
    </Sheet.Header>

    <div class="flex-1 space-y-6 overflow-y-auto p-4 text-sm">
      <section class="space-y-1" aria-label="Where it stands">
        {#if rank !== null && preferState}
          <p>
            <span class="font-medium">Preferred {whereWords(country)}, number {rank}.</span>
            {PREFERENCE_STATE_WORDS[preferState]}
          </p>
        {/if}
        {#if page && reason}
          <p class="flex items-start gap-2">
            <StatusDot dot="red" class="mt-1.5" />
            <span>
              Not usable {whereWords(country)}. {notUsableSentence(reason, page, country)}
            </span>
          </p>
        {:else if row && status}
          <p class="flex items-start gap-2">
            <StatusDot dot={status.dot} class="mt-1.5" />
            <span>{deliverySentence(row)}</span>
          </p>
        {/if}
      </section>

      {#if row && page}
        <section class="space-y-1.5">
          {@render section('Checks')}
          <p>{checkSentence(row)}</p>
          <!-- Not allowed: the check's own sentence above says it already. -->
          {#if offChip && row.useAnyway}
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
                <li class="px-2.5 py-1.5">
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
                </li>
              {/each}
            </ul>
          {/if}
        </section>

        <section class="space-y-1.5">
          {@render section('Ports and nodes')}
          {#if ports.length === 0}
            <p class="text-muted-foreground">No port uses its list yet.</p>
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
                ? 'No node behind these ports is fronted yet.'
                : `Handed out on ${row.delivery.inUseOn} of ${row.delivery.nodes} ${row.delivery.nodes === 1 ? 'node' : 'nodes'}.`}
            </p>
          {/if}
          <Link
            href={edgesPaths.family(page.list.slug)}
            class="text-primary text-sm underline underline-offset-4"
          >
            Open the list
          </Link>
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

      <section class="space-y-3 border-t pt-4" aria-label="Actions">
        {@render section('Actions')}
        {#if curated.length > 0 || country === EVERYWHERE}
          <div class="flex flex-wrap items-center gap-2">
            <label class="sr-only" for={`${uid}-prefer`}>Country to prefer it in</label>
            <select id={`${uid}-prefer`} bind:value={preferWhere} class={SELECT}>
              <option value={EVERYWHERE}>Everywhere</option>
              {#each curated as cc (cc)}<option value={cc}>{cc}</option>{/each}
            </select>
            {#if preferWhere === country && rank !== null}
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
                variant="outline"
                size="sm"
                disabled={busy || !name}
                onclick={() => prefer(preferWhere, true)}
              >
                Prefer in {countryTab(preferWhere)}
              </Button>
            {/if}
          </div>
        {/if}

        {#if row && page}
          {#if curated.length > 0}
            <div class="flex flex-wrap items-center gap-2">
              <label class="sr-only" for={`${uid}-block`}>Country to block it in</label>
              <select id={`${uid}-block`} bind:value={where} class={SELECT}>
                {#each curated as cc (cc)}<option value={cc}>{cc}</option>{/each}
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
                {row.useAnyway ? 'Stop allowing off-network' : 'Allow off-network'}
              </Button>
            </div>
          {/if}

          {#if others.length > 0 && row.status !== 'burned'}
            <div class="space-y-2">
              <div class="flex flex-wrap items-center gap-2">
                <label class="sr-only" for={`${uid}-move`}>List to move it to</label>
                <select id={`${uid}-move`} bind:value={moveTo} class={SELECT}>
                  <option value="" disabled>Another list</option>
                  {#each others as l (l.slug)}
                    {@const verdict = found?.lists.find((x) => x.slug === l.slug)}
                    <option value={l.slug}>
                      {l.label}{verdict ? (verdict.ok ? ' (serves it)' : ' (refuses it)') : ''}
                    </option>
                  {/each}
                </select>
                <Button variant="outline" size="sm" disabled={busy || !moveTo} onclick={move}>
                  Move
                </Button>
                <Button variant="ghost" size="sm" disabled={busy} onclick={findList}>
                  Find a list for it
                </Button>
              </div>
              {#if found}
                <p class="text-muted-foreground text-xs" aria-live="polite">
                  {found.lists.some((l) => l.ok && !l.holds)
                    ? 'Lists whose cover site serves it are marked.'
                    : 'No other list’s cover site serves it.'}
                </p>
              {/if}
            </div>
          {/if}

          <div class="flex flex-wrap gap-2 border-t pt-3">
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
                Burn
              </Button>
            {/if}
            <Button variant="ghost" size="sm" disabled={busy} onclick={() => act('recheck')}>
              Check again
            </Button>
          </div>
        {/if}
      </section>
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
  title={`Burn ${name ?? 'this SNI'}?`}
  body="A burned SNI leaves every member's list at once and can never be used again."
  typed="burn"
  confirmLabel="Burn"
  danger
  onConfirm={() => {
    burnOpen = false;
    void act('burn');
  }}
/>
<ConfirmDialog
  bind:open={offOpen}
  title={offOn ? 'Allow it off-network?' : 'Stop allowing it off-network?'}
  body={offOn
    ? 'It resolves outside its list’s network, so it does not match the network of the address it is shown on. Allow it only if you know it works where members are. The other checks still apply.'
    : 'It is checked against its list’s network again. If it still resolves outside it, it fails and leaves members like any failing SNI.'}
  confirmLabel={offOn ? 'Allow off-network' : 'Stop allowing'}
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
