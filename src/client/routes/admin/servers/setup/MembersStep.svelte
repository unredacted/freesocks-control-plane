<script lang="ts">
  /**
   * Set up FCP, step 2: How members connect. The seeded modes as plain cards
   * (setupModel.ts MEMBER_CARDS; XHTTP under Advanced), each a tick. A REALITY
   * pick asks for its SNI list inline: an existing one, or a cover site and
   * SNIs typed here (never a default), which makes the list, turns SNI checks
   * on (`edge.sni.enabled`) and checks its SNIs at once (`sni/start-list`).
   * The step goes on once one SNI has passed: the set-up run needs a usable one.
   *
   * Props:
   *   modes: string[]              (bindable) the picked seeded modes (URL `?modes=`)
   *   listSlug: string | null      (bindable) the SNI list (URL `?list=`)
   *   setUp: boolean               the backend is set up already: read-only
   *   onNext: () => void
   *   footer, head                 (bindable, out)
   */
  import { createQuery, useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { apiErrorMessage } from '@client/lib/errors';
  import {
    familiesQuery,
    fetchFamily,
    invalidateSni,
    patchSniConfig,
    sniConfigQuery,
    sniKeys,
    startList,
  } from '@client/lib/sniApi';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import { cn } from '@client/lib/utils';
  import { checkSentence } from '../../edges/names/lib/sniPageWords';
  import { sniErrorWords } from '../../edges/names/lib/words';
  import { codeOf } from '../lib/run';
  import AdvancedFold from '../ui/AdvancedFold.svelte';
  import {
    MEMBER_CARDS,
    MORE_MODES,
    listCheckWords,
    listNameFor,
    membersProblem,
    needsSniList,
    parseCoverSite,
    parseSnis,
    snisProblem,
  } from './setupModel';
  import { setupModeName } from './setupNames';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  interface Props {
    modes: string[];
    listSlug: string | null;
    setUp: boolean;
    onNext: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    modes = $bindable([]),
    listSlug = $bindable(null),
    setUp,
    onNext,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const W = SETUP_WORDS.members;
  const L = W.list;
  const qc = useQueryClient();
  const uid = $props.id();
  const config = sniConfigQuery();
  const families = familiesQuery();
  // Named as Connection modes names them (setupNames.ts).
  const catalog = adminConnectionModesQuery();
  const nameOf = (mode: string) => setupModeName(mode, catalog.data);
  const usable = $derived((families.data?.families ?? []).filter((f) => f.enabled));

  const toggle = (mode: string) =>
    (modes = modes.includes(mode) ? modes.filter((m) => m !== mode) : [...modes, mode]);
  const wantsList = $derived(needsSniList(modes));

  // --- the SNI list
  let way = $state<'new' | 'existing'>('new');
  let picked = $state('');
  let site = $state('');
  let snisText = $state('');
  let tried = $state(false);
  let making = $state(false);
  let makeError = $state<string | null>(null);
  const cover = $derived(parseCoverSite(site));
  const snis = $derived(parseSnis(snisText));
  const siteProblem = $derived('problem' in cover ? cover.problem : null);
  const sniProblem = $derived(snisProblem(snis));
  $effect(() => {
    if (usable.length > 0 && !listSlug && way === 'new' && !site && !snisText) way = 'existing';
  });

  // The list's SNIs, read every 3 s until one passes.
  const detail = createQuery(() => ({
    queryKey: sniKeys.family(listSlug ?? ''),
    queryFn: () => fetchFamily(listSlug!),
    enabled: !!listSlug,
    refetchInterval: (q: { state: { data?: { family: { counts: { ready: number } } } } }) =>
      (q.state.data?.family.counts.ready ?? 0) > 0 ? 30_000 : 3_000,
  }));
  const names = $derived(
    (detail.data?.names ?? []).filter((n) => n.status === 'active' || n.status === 'suspended'),
  );
  const check = $derived(
    detail.data
      ? listCheckWords({
          ready: names.filter((n) => n.qualification === 'ok').length,
          waiting: names.filter((n) => n.qualification === 'pending').length,
          failing: names.filter((n) => n.qualification === 'failed').length,
        })
      : null,
  );
  const listReady = $derived(!!listSlug && !!check?.ready);

  async function make() {
    tried = true;
    makeError = null;
    if (way === 'existing') {
      if (picked) listSlug = picked;
      return;
    }
    if (siteProblem || sniProblem || 'problem' in cover) return;
    making = true;
    try {
      // The check only runs while SNI checks are on.
      if (config.data && !config.data.config.enabled) await patchSniConfig({ enabled: true });
      const name = listNameFor(
        cover.address,
        (families.data?.families ?? []).flatMap((f) => [f.slug, ...f.formerSlugs]),
      );
      const made = await startList({
        ...name,
        targetAddress: cover.address,
        targetPort: cover.port,
        names: snis,
      });
      listSlug = made.slug;
    } catch (e) {
      makeError = codeOf(e) ? sniErrorWords(codeOf(e)) : apiErrorMessage(e);
    } finally {
      making = false;
      invalidateSni(qc);
    }
  }

  $effect(() => {
    head = { heading: W.heading, description: setUp ? W.alreadySetUp : W.description };
    if (setUp) {
      footer = { ...EMPTY_FOOTER, primary: { label: 'Continue', run: onNext } };
      return;
    }
    const problem = membersProblem(modes, listReady);
    footer =
      wantsList && !listSlug
        ? {
            ...EMPTY_FOOTER,
            primary: {
              label: way === 'existing' ? 'Use this list' : L.make,
              run: () => void make(),
              busy: making,
              disabled: way === 'existing' && !picked,
            },
          }
        : {
            ...EMPTY_FOOTER,
            primary: { label: 'Continue', run: onNext, disabled: problem !== null },
            note: null,
          };
  });

  const OPT =
    'grid w-full cursor-pointer grid-cols-[18px_minmax(0,1fr)_auto] items-start gap-2.5 rounded-[10px] border p-3 text-start outline-none has-[:focus-visible]:ring-3 has-[:focus-visible]:ring-ring/50';
</script>

{#snippet card(mode: string, title: string, line: string, chip: string | null, hint: boolean)}
  {@const on = modes.includes(mode)}
  <label class={cn(OPT, on ? 'border-primary bg-primary/5' : 'bg-card')} data-mode={mode}>
    <input
      type="checkbox"
      class="accent-primary mt-0.5 size-4"
      checked={on}
      disabled={setUp}
      onchange={() => toggle(mode)}
    />
    <span class="min-w-0">
      <b class="block text-[13.5px] font-semibold">{title}</b>
      <small class="text-muted-foreground block text-xs">{line}</small>
    </span>
    {#if chip}
      <span
        class={cn(
          'rounded-md border px-2 py-0.5 text-[11.5px] whitespace-nowrap max-sm:col-start-2 max-sm:justify-self-start',
          hint ? 'text-success border-success/30' : 'text-muted-foreground',
        )}
      >
        {chip}
      </span>
    {/if}
  </label>
{/snippet}

<div class="space-y-4">
  <div class="flex flex-col gap-2" role="group" aria-label="Ways members connect">
    {#each MEMBER_CARDS as c (c.id)}
      {@render card(
        c.mode,
        nameOf(c.mode),
        c.line,
        c.recommended ? 'Recommended' : c.needs,
        c.recommended,
      )}
    {/each}
  </div>

  {#if wantsList && !setUp}
    <section
      class="bg-muted/30 space-y-3 rounded-[10px] border p-3.5"
      aria-labelledby={`${uid}-list`}
      data-slot="sni-list"
    >
      <div>
        <h3 id={`${uid}-list`} class="text-sm font-semibold">{L.heading}</h3>
        <p class="text-muted-foreground text-xs">{L.line}</p>
      </div>
      {#if listSlug}
        <ul class="bg-card divide-y rounded-lg border" aria-live="polite">
          {#each names as n (n.name)}
            <li class="flex items-start gap-3 px-3 py-2.5 text-sm">
              {#if n.qualification === 'ok'}
                <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
              {:else if n.qualification === 'failed'}
                <CircleX class="text-destructive mt-0.5 size-4 shrink-0" aria-hidden="true" />
              {:else}
                <LoaderCircle
                  class="text-info mt-0.5 size-4 shrink-0 animate-spin"
                  aria-hidden="true"
                />
              {/if}
              <span class="min-w-0 flex-1">
                <span class="block font-mono text-[13px]">{n.name}</span>
                <span class="text-muted-foreground block text-xs">{checkSentence(n)}</span>
              </span>
            </li>
          {:else}
            <li class="text-muted-foreground px-3 py-2.5 text-sm">{L.checking}</li>
          {/each}
        </ul>
        {#if check}
          <p
            class={cn('text-sm', check.ready ? 'text-success' : 'text-muted-foreground')}
            role="status"
          >
            {check.line}
          </p>
        {/if}
        <Button
          variant="link"
          size="sm"
          class="h-auto px-0"
          onclick={() => {
            listSlug = null;
            tried = false;
          }}
        >
          {check && !check.ready && names.every((n) => n.qualification !== 'pending')
            ? L.tryOthers
            : L.another}
        </Button>
      {:else}
        {#if usable.length > 0}
          <div class="flex flex-wrap gap-1.5" role="radiogroup" aria-label={L.heading}>
            {#each [['existing', L.useExisting], ['new', L.makeNew]] as const as [id, label] (id)}
              <button
                type="button"
                role="radio"
                aria-checked={way === id}
                class={cn(
                  'rounded-md border px-2.5 py-1 text-xs',
                  way === id ? 'bg-primary text-primary-foreground border-transparent' : 'bg-card',
                )}
                onclick={() => (way = id)}
              >
                {label}
              </button>
            {/each}
          </div>
        {/if}
        {#if way === 'existing' && usable.length > 0}
          <div class="space-y-1.5">
            <Label for={`${uid}-pick`}>SNI list</Label>
            <select
              id={`${uid}-pick`}
              class="bg-background w-full rounded-md border px-3 py-2 text-sm"
              bind:value={picked}
            >
              <option value="">Pick an SNI list</option>
              {#each usable as f (f.slug)}
                <option value={f.slug}>{f.label} ({f.counts.ready} usable)</option>
              {/each}
            </select>
          </div>
        {:else}
          <form
            class="space-y-3"
            novalidate
            onsubmit={(e) => {
              e.preventDefault();
              void make();
            }}
          >
            <div class="space-y-1.5">
              <Label for={`${uid}-site`}>{L.site}</Label>
              <Input
                id={`${uid}-site`}
                bind:value={site}
                placeholder={L.sitePlaceholder}
                autocomplete="off"
                spellcheck={false}
                class="font-mono"
                aria-invalid={tried && !!siteProblem}
              />
              <p
                class={cn(
                  'text-xs',
                  tried && siteProblem ? 'text-destructive' : 'text-muted-foreground',
                )}
              >
                {tried && siteProblem ? siteProblem : L.siteHelp}
              </p>
            </div>
            <div class="space-y-1.5">
              <Label for={`${uid}-snis`}>{L.snis}</Label>
              <textarea
                id={`${uid}-snis`}
                bind:value={snisText}
                placeholder={L.snisPlaceholder}
                rows="3"
                spellcheck="false"
                autocapitalize="off"
                aria-invalid={tried && !!sniProblem}
                class="border-input focus-visible:ring-ring/50 w-full rounded-md border bg-transparent px-3 py-2 font-mono text-sm outline-none focus-visible:ring-3"
              ></textarea>
              <p
                class={cn(
                  'text-xs',
                  tried && sniProblem ? 'text-destructive' : 'text-muted-foreground',
                )}
              >
                {tried && sniProblem ? sniProblem : L.snisHelp}
              </p>
            </div>
            <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
          </form>
        {/if}
        {#if makeError}<p class="text-destructive text-sm" role="alert">{makeError}</p>{/if}
      {/if}
    </section>
  {/if}

  <AdvancedFold label={W.more} hint={W.moreHint}>
    <div class="flex flex-col gap-2 pt-2">
      {#each MORE_MODES as m (m.mode)}
        {@render card(m.mode, nameOf(m.mode), m.line, null, false)}
      {/each}
    </div>
  </AdvancedFold>
</div>
