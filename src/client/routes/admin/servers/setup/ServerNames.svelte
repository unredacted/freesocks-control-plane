<script lang="ts">
  /** Step 2, REALITY. Only explicit review actions may enable global settings,
   * save a list, start discovery or add names. The server checks saved names. */
  import { tick } from 'svelte';
  import { createQuery, useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { apiErrorMessage } from '@client/lib/errors';
  import {
    addCandidates,
    createFamily,
    familiesQuery,
    familyFindsQuery,
    fetchFamily,
    invalidateSni,
    patchSniConfig,
    readTargetCert,
    sniConfigQuery,
    sniKeys,
    startList,
  } from '@client/lib/sniApi';
  import { usableCandidate } from '@shared/contracts/sni';
  import { checkSentence } from '../../edges/names/lib/sniPageWords';
  import { CHECK_WORDS, sniErrorWords } from '../../edges/names/lib/words';
  import { codeOf } from '../lib/run';
  import {
    listCheckWords,
    listNameFor,
    parseCoverSite,
    parseSnis,
    snisProblem,
  } from './setupModel';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  let {
    listSlug = $bindable(null),
    onBack,
    onNext,
    nextLabel,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: {
    listSlug: string | null;
    onBack: () => void;
    onNext: () => void;
    nextLabel: string;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  } = $props();
  const L = SETUP_WORDS.members.list;
  const qc = useQueryClient();
  const uid = $props.id();
  const config = sniConfigQuery();
  const families = familiesQuery();
  const usable = $derived((families.data?.families ?? []).filter((f) => f.enabled));
  let choice = $state<'new' | 'existing' | null>(null);
  let picked = $state('');
  let site = $state('');
  let text = $state('');
  let error = $state('');
  let busy = $state(false);
  let showingFinds = $state(false);
  let selected = $state<string[]>([]);
  const existing = $derived(usable.length > 0 && (choice ? choice === 'existing' : !site && !text));
  const checksOn = $derived(config.data?.config.enabled);
  const detail = createQuery(() => ({
    queryKey: sniKeys.family(listSlug ?? ''),
    queryFn: () => fetchFamily(listSlug!),
    enabled: !!listSlug,
    refetchInterval: (q) => ((q.state.data?.family.counts.ready ?? 0) > 0 ? 30_000 : 3_000),
  }));
  const family = $derived(detail.data?.family);
  const names = $derived(
    (detail.data?.names ?? []).filter((n) => n.status === 'active' || n.status === 'suspended'),
  );
  const check = $derived(family && listCheckWords(family.counts));
  const finds = familyFindsQuery(
    () => listSlug ?? '',
    () => 'new',
    () => !!listSlug && showingFinds,
  );
  const suggestions = $derived((finds.data?.candidates ?? []).filter(usableCandidate));
  let limit = $state(20);
  const available = $derived(suggestions.slice(0, limit));
  const chosen = $derived(available.filter((c) => selected.includes(c.name)).map((c) => c.name));

  type Target = { slug: string; label: string; targetAddress: string; targetPort: number };
  type Review = {
    target: Target;
    create: boolean;
    enableChecks: boolean;
    enableSearch: boolean;
  } & ({ kind: 'find' } | { kind: 'paste' | 'add'; names: string[] });
  let review = $state<Review | null>(null);

  async function prepare(kind: Review['kind']) {
    error = '';
    if (busy || !config.data || (!listSlug && !families.data)) return;
    let target: Target;
    if (listSlug && !family?.enabled) return;
    if (listSlug && family) {
      target = {
        slug: family.slug,
        label: family.label,
        targetAddress: family.target.address,
        targetPort: family.target.port,
      };
    } else {
      const cover = parseCoverSite(site);
      const problem = kind === 'paste' ? snisProblem(parseSnis(text)) : null;
      if ('problem' in cover || problem) {
        const badSite = 'problem' in cover;
        error = badSite ? cover.problem : problem!;
        await tick();
        document.getElementById(uid + (badSite ? '-site' : '-snis'))?.focus();
        return;
      }
      if (!families.data) return;
      const taken = families.data.families.flatMap((f) => [f.slug, ...f.formerSlugs]);
      target = {
        ...listNameFor(cover.address, taken),
        targetAddress: cover.address,
        targetPort: cover.port,
      };
    }
    review = {
      target,
      create: !listSlug,
      enableChecks: !checksOn,
      enableSearch: kind === 'find' && !config.data.hunt?.enabled,
      ...(kind === 'find' ? { kind } : { kind, names: kind === 'add' ? chosen : parseSnis(text) }),
    };
  }

  async function apply(plan: Review | null) {
    if (busy || !config.data) return;
    if (
      plan &&
      !plan.create &&
      (!family?.enabled || plan.target.slug !== family.slug || detail.isError)
    ) {
      error = 'The saved list has changed or could not be read. Check it again.';
      review = null;
      showingFinds = false;
      return;
    }
    error = '';
    busy = true;
    let switched = false;
    try {
      // A null plan is the separate, labelled "Enable checks" action on a saved list.
      if (!plan || plan.enableChecks || plan.enableSearch) {
        await patchSniConfig({
          ...(!plan || plan.enableChecks ? { enabled: true } : {}),
          ...(plan?.enableSearch ? { hunt: { enabled: true } } : {}),
        });
        switched = true;
      }
      if (!plan) return;
      const { target } = plan;
      if (plan.kind === 'paste') {
        const made = await startList({ ...target, names: plan.names });
        listSlug = made.slug;
      } else if (plan.kind === 'find') {
        if (plan.create) {
          await createFamily({ ...target, requireH2: false });
          // Discovery may fail independently. Keep and reuse the saved list.
          listSlug = target.slug;
          review = null;
        }
        const result = await readTargetCert(target.slug);
        if (!result.ok) {
          error = CHECK_WORDS[result.code ?? ''] ?? 'Could not read the cover site certificate.';
          review = null;
          return;
        }
        selected = [];
        limit = 20;
        showingFinds = true;
      } else {
        const result = await addCandidates(target.slug, plan.names);
        if (result.added !== plan.names.length)
          error =
            'Added ' +
            result.added +
            ' of ' +
            plan.names.length +
            ' names. Check the saved list below.';
        showingFinds = false;
      }
      review = null;
    } catch (e) {
      error =
        (switched ? 'Settings saved. ' : '') +
        (codeOf(e) ? sniErrorWords(codeOf(e)) : apiErrorMessage(e));
      review = null;
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }

  function back() {
    if (busy) return;
    error = '';
    if (review) review = null;
    else if (showingFinds) showingFinds = false;
    else onBack();
  }
  function useList() {
    if (!usable.some((f) => f.slug === picked)) return;
    listSlug = picked;
    error = '';
  }
  $effect(() => {
    // Observe both query results independently. Either request may finish first.
    const lists = families.data;
    const settings = config.data;
    const loading = !settings || (!listSlug && !lists);
    const base = { ...EMPTY_FOOTER, back: { label: 'Back', run: back } };
    if (review) {
      const plan = review;
      head = {
        heading:
          plan.kind === 'find'
            ? 'Review name search'
            : plan.kind === 'add'
              ? 'Review server names'
              : 'Review SNI list',
        description: 'Check what FCP will save before you continue.',
      };
      footer = {
        ...base,
        primary: {
          label:
            plan.kind === 'find'
              ? plan.create
                ? 'Save and find'
                : 'Find names'
              : plan.kind === 'add'
                ? 'Add and check'
                : 'Save and check',
          run: () => void apply(plan),
          busy,
          disabled: loading,
        },
      };
    } else if (showingFinds) {
      head = {
        heading: 'Choose names to add',
        description:
          'These names passed a preliminary check. Only the names you select will be added.',
      };
      footer = {
        ...base,
        primary: {
          label: 'Review names',
          run: () => void prepare('add'),
          disabled: !chosen.length || loading || !family?.enabled || detail.isError,
          busy,
        },
      };
    } else if (listSlug) {
      head =
        checksOn === false && family?.enabled
          ? {
              heading: 'Enable SNI checks?',
              description:
                'Checks are off across FCP. Enabling them affects all lists and keeps their existing names.',
            }
          : {
              heading: 'Check server names',
              description: 'One active name must pass before setup can continue.',
            };
      footer = {
        ...base,
        primary:
          checksOn === false && family?.enabled
            ? { label: 'Enable checks', run: () => void apply(null), busy }
            : {
                label: nextLabel,
                run: onNext,
                disabled: !checksOn || !family?.enabled || !check?.ready || detail.isError,
                busy,
              },
      };
    } else {
      head = { heading: L.heading, description: L.line };
      footer = {
        ...base,
        primary: existing
          ? {
              label: 'Use this list',
              run: useList,
              disabled: !usable.some((f) => f.slug === picked) || loading,
            }
          : { label: 'Review list', run: () => void prepare('paste'), disabled: loading },
      };
    }
  });
</script>

<section class="space-y-3 text-sm" data-slot="sni-list" aria-label={L.heading}>
  {#if error}<p class="text-destructive" role="alert">{error}</p>{/if}
  {#if (config.isError && !config.data) || (!listSlug && families.isError && !families.data)}
    <p role="alert">Could not load SNI settings or lists.</p>
    <Button
      variant="outline"
      onclick={() => {
        void families.refetch();
        void config.refetch();
      }}
    >
      Try again
    </Button>
  {:else if review}
    <div class="bg-popover divide-y rounded-xl border">
      <div class="space-y-1 p-4">
        <b>{review.create ? 'New list' : 'Saved list'} · {review.target.label}</b>
        <p>
          Cover site · <span class="font-mono">
            {review.target.targetAddress}:{review.target.targetPort}
          </span>
        </p>
      </div>
      {#if review.kind === 'add' && family?.bindings}
        <p class="p-4">
          This list is in use. Passing names can reach members on all {family.bindings} linked transports.
        </p>
      {/if}
      {#if review.kind === 'find'}
        <p class="p-4">
          {review.create ? 'Save an empty list, then read' : 'Read'} the cover site’s certificate and
          check the names it lists. FCP saves the results as suggestions. You choose what to add.
        </p>
      {:else}
        <div class="space-y-1 p-4">
          <b>
            {review.names.length}
            {review.names.length === 1 ? 'name' : 'names'} to save and check
          </b>
          {#each review.names as n (n)}<p class="font-mono">{n}</p>{/each}
        </div>
      {/if}
    </div>
    {#if review.enableChecks || review.enableSearch}
      <div class="bg-info-soft space-y-1 rounded-xl p-3.5">
        <b>Changes across FCP</b>
        {#if review.enableChecks}<p>Turn on SNI checks for all lists.</p>{/if}
        {#if review.enableSearch}<p>
            Turn on name discovery, including scheduled searches for networks already included.
          </p>{/if}
        <p class="text-muted-foreground text-[13px]">
          These settings stay on even if the next action fails.
        </p>
      </div>
    {/if}
  {:else if showingFinds}
    <div class="bg-popover divide-y rounded-xl border">
      <p class="p-3.5 font-semibold">{family?.label ?? listSlug} · {family?.target.address}</p>
      {#each available as c (c.name)}
        <label class="flex min-h-11 cursor-pointer items-center gap-3 px-3.5 py-2.5">
          <input
            class="accent-primary size-4 shrink-0"
            type="checkbox"
            value={c.name}
            bind:group={selected}
          />
          <span class="font-mono">{c.name}</span>
        </label>
      {:else}
        <p class="p-3.5" role="status">
          {finds.isError
            ? 'Could not load suggestions.'
            : finds.isPending || finds.data?.counts.unchecked
              ? 'Checking suggestions…'
              : 'No matching names yet. Try again later or go back to paste names in a new list.'}
        </p>
      {/each}
    </div>
    {#if suggestions.length > limit}
      <Button variant="outline" onclick={() => (limit += 20)}>Show more names</Button>
    {/if}
    <Button variant="outline" onclick={() => void finds.refetch()} disabled={finds.isFetching}>
      Refresh results
    </Button>
  {:else if listSlug}
    {#if detail.isError}
      <p role="alert">Could not read this list. Try again or choose another.</p>
      <Button variant="outline" onclick={() => void detail.refetch()}>Try again</Button>
    {:else if family}
      <div class="bg-popover divide-y rounded-xl border">
        <div class="p-3.5">
          <b>{family.label}</b>
          <p class="text-muted-foreground">
            Cover site · {family.target.address}:{family.target.port}
          </p>
        </div>
        <ul class="divide-y" aria-live="polite">
          {#each names as n (n.name)}
            <li class="flex items-start gap-3 p-3.5">
              {#if n.qualification === 'ok' && n.status === 'active'}
                <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
              {:else if n.qualification === 'pending'}
                <LoaderCircle
                  class="text-info mt-0.5 size-4 shrink-0 animate-spin"
                  aria-hidden="true"
                />
              {:else}
                <CircleX class="text-destructive mt-0.5 size-4 shrink-0" aria-hidden="true" />
              {/if}
              <span>
                <span class="block font-mono">{n.name}</span>
                <span class="text-muted-foreground text-[13px]">
                  {n.status === 'suspended' ? 'Suspended. ' : ''}{checkSentence(n)}
                </span>
              </span>
            </li>
          {:else}<li class="p-3.5">This list has no active names.</li>{/each}
        </ul>
      </div>
      {#if !family.enabled}
        <p role="alert">This list is off. Choose an enabled list.</p>
      {:else if checksOn && check && names.length}
        <p class={check.ready ? 'text-success' : 'text-muted-foreground'} role="status">
          {check.line}
        </p>
      {/if}
    {:else}<p role="status">Loading list…</p>{/if}
    <div class="flex flex-wrap gap-2">
      {#if family?.enabled && !check?.ready}
        <Button
          disabled={busy || !config.data}
          variant="outline"
          onclick={() => void prepare('find')}
        >
          Find names
        </Button>
      {/if}
      <Button
        variant="link"
        disabled={busy}
        onclick={() => {
          listSlug = null;
          error = '';
          choice = 'new';
        }}
      >
        {check && !check.ready && names.length ? L.tryOthers : L.another}
      </Button>
    </div>
  {:else if !families.data || !config.data}
    <p role="status">Loading lists…</p>
  {:else}
    {#if usable.length}
      <div
        class="grid grid-cols-2 rounded-lg border p-1"
        role="radiogroup"
        aria-label="Server names"
      >
        {#each [['existing', L.useExisting], ['new', L.makeNew]] as const as [id, label] (id)}
          <label
            class="has-checked:bg-primary/10 has-checked:text-primary has-checked:font-semibold flex min-h-11 cursor-pointer items-center justify-center rounded-md text-[13px] has-focus-visible:ring-2"
          >
            <input
              type="radio"
              name={uid + '-way'}
              class="sr-only"
              checked={existing === (id === 'existing')}
              value={id}
              onchange={() => {
                choice = id;
                error = '';
              }}
            />
            {label}
          </label>
        {/each}
      </div>
    {/if}
    {#if existing}
      <div class="bg-popover space-y-2 rounded-xl border p-4">
        <Label for={uid + '-pick'}>SNI list</Label>
        <select
          id={uid + '-pick'}
          class="bg-background w-full rounded-md border px-3 py-2 text-sm"
          bind:value={picked}
        >
          <option value="">Pick an SNI list</option>
          {#each usable as f (f.slug)}<option value={f.slug}>
              {f.label} ({f.counts.ready} usable)
            </option>{/each}
        </select>
        <p class="text-muted-foreground text-[13px]">
          View the saved checks first. Choosing a list changes nothing.
        </p>
      </div>
    {:else}
      <form
        class="bg-popover divide-y rounded-xl border"
        novalidate
        onsubmit={(e) => {
          e.preventDefault();
          void prepare('paste');
        }}
        oninput={() => (error = '')}
      >
        <div class="space-y-2 p-4">
          <Label for={uid + '-site'}>{L.site}</Label>
          <Input
            id={uid + '-site'}
            bind:value={site}
            placeholder={L.sitePlaceholder}
            autocomplete="off"
            spellcheck={false}
            class="font-mono"
          />
          <p class="text-muted-foreground text-[13px]">{L.siteHelp}</p>
        </div>
        <div class="space-y-2 p-4">
          <div class="flex flex-wrap items-center justify-between gap-1">
            <Label for={uid + '-snis'}>{L.snis}</Label>
            <Button type="button" size="sm" variant="outline" onclick={() => void prepare('find')}>
              Find names
            </Button>
          </div>
          <textarea
            id={uid + '-snis'}
            bind:value={text}
            placeholder={L.snisPlaceholder}
            rows="3"
            spellcheck="false"
            autocapitalize="off"
            class="border-input focus-visible:ring-ring/50 w-full rounded-md border px-3 py-2 font-mono text-sm outline-none focus-visible:ring-3"
          ></textarea>
          <p class="text-muted-foreground text-[13px]">
            Paste one name per line or find names on the site’s certificate.
          </p>
        </div>
      </form>
      <p class="text-muted-foreground text-[13px]">
        You’ll review the list before saving it{!checksOn
          ? ' and turning on SNI checks across FCP'
          : ''}.
      </p>
    {/if}
  {/if}
</section>
