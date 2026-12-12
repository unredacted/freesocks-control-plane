<script lang="ts">
  /**
   * Set up FCP, step 2: How members connect. The seeded modes as plain cards
   * (setupModel.ts MEMBER_CARDS; XHTTP under Advanced), each a tick. A REALITY
   * pick asks for its SNI list inline: an existing one, or a cover site and
   * SNIs typed here (never a default), which makes the list, turns SNI checks
   * on (`edge.sni.enabled`) and checks its SNIs at once (`sni/start-list`).
   * The step goes on once one SNI has passed: the set-up run needs a usable one.
   * A WebSocket pick asks for the DNS account and zone its nodes get their
   * hostnames in (../components/OriginDnsFields.svelte, the setup form's own
   * fields): without one a WebSocket node's setup stops for want of a name.
   *
   * Props:
   *   modes: string[]              (bindable) the picked seeded modes (URL `?modes=`)
   *   listSlug: string | null      (bindable) the SNI list (URL `?list=`)
   *   origin: { accountId, zoneId } (bindable) the zone for node hostnames (URL `?dns=&zone=`)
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
  import { providersQuery } from '@client/lib/edgesApi';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import { cn } from '@client/lib/utils';
  import { checkSentence } from '../../edges/names/lib/sniPageWords';
  import { sniErrorWords } from '../../edges/names/lib/words';
  import ProviderAccountDialog from '../../edges/forms/ProviderAccountDialog.svelte';
  import OriginDnsFields from '../components/OriginDnsFields.svelte';
  import { codeOf } from '../lib/run';
  import { originAccountsOf } from '../lib/setupChange';
  import AdvancedFold from '../ui/AdvancedFold.svelte';
  import {
    MEMBER_CARDS,
    MORE_MODES,
    listCheckWords,
    listNameFor,
    membersProblem,
    needsOriginDns,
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
    origin: { accountId: string; zoneId: string };
    configured: string[];
    setUp: boolean;
    onNext: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    modes = $bindable([]),
    listSlug = $bindable(null),
    origin = $bindable({ accountId: '', zoneId: '' }),
    configured,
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

  // --- the zone for WebSocket node hostnames
  const wantsOrigin = $derived(needsOriginDns(modes) && !setUp);
  const providers = providersQuery();
  const dnsAccounts = $derived(originAccountsOf(providers.data?.accounts ?? []));
  let accountOpen = $state(false);
  // A lone DNS account is picked (its lone zone then is too, in the fields).
  $effect(() => {
    if (wantsOrigin && !origin.accountId && dnsAccounts.length === 1)
      origin = { accountId: dnsAccounts[0]!.id, zoneId: '' };
  });

  const toggle = (mode: string) =>
    (modes = modes.includes(mode) ? modes.filter((m) => m !== mode) : [...modes, mode]);
  const wantsList = $derived(needsSniList(modes));

  // --- the SNI list
  let choice = $state<'new' | 'existing' | null>(null);

  let picked = $state('');
  let site = $state('');
  let snisText = $state('');
  const way = $derived(
    !usable.length ? 'new' : (choice ?? (site || snisText ? 'new' : 'existing')),
  );
  let tried = $state(false);
  let making = $state(false);
  let makeError = $state<string | null>(null);
  const cover = $derived(parseCoverSite(site));
  const snis = $derived(parseSnis(snisText));
  const siteProblem = $derived('problem' in cover ? cover.problem : null);
  const sniProblem = $derived(snisProblem(snis));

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

  // The set-up run binds the list's SNIs, and that is refused while SNI checks
  // are off: they are turned on for a list made here AND one picked or kept.
  async function sniOn() {
    const c = config.data ?? (await config.refetch()).data;
    if (!c?.config.enabled) {
      await patchSniConfig({ enabled: true });
      invalidateSni(qc);
    }
  }

  async function make() {
    tried = true;
    makeError = null;
    if (way === 'existing' && !picked) return;
    const target = cover;
    if (way === 'new' && (siteProblem || sniProblem || 'problem' in target)) return;
    making = true;
    try {
      await sniOn();
      if (way === 'existing' || 'problem' in target) {
        listSlug = picked;
        return;
      }
      const name = listNameFor(
        target.address,
        (families.data?.families ?? []).flatMap((f) => [f.slug, ...f.formerSlugs]),
      );
      const made = await startList({
        ...name,
        targetAddress: target.address,
        targetPort: target.port,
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

  // Continue with a list (one kept in the URL from an earlier visit too): SNI checks on first.
  let continuing = $state(false);
  async function next() {
    makeError = null;
    if (!wantsList) return onNext();
    continuing = true;
    try {
      await sniOn();
      onNext();
    } catch (e) {
      makeError = codeOf(e) ? sniErrorWords(codeOf(e)) : apiErrorMessage(e);
    } finally {
      continuing = false;
    }
  }

  $effect(() => {
    head = { heading: W.heading, description: setUp ? W.alreadySetUp : W.description };
    if (setUp) {
      footer = { ...EMPTY_FOOTER, primary: { label: 'Continue', run: onNext } };
      return;
    }
    const problem = membersProblem(modes, listReady, !!origin.accountId && !!origin.zoneId);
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
            primary: {
              label: 'Review setup',
              run: () => void next(),
              busy: continuing,
              disabled: problem !== null,
            },
            note: null,
          };
  });

  const OPT =
    'grid w-full cursor-pointer grid-cols-[18px_minmax(0,1fr)] items-start gap-2.5 rounded-none border-s-2 border-transparent p-3 text-start outline-none has-[:focus-visible]:ring-3 has-[:focus-visible]:ring-ring/50';
</script>

{#snippet card(mode: string, title: string, line: string, chip: string | null, hint: boolean)}
  {@const on = modes.includes(mode)}
  <label class={cn(OPT, on ? 'border-s-primary bg-primary/5' : 'bg-card')} data-mode={mode}>
    <input
      type="checkbox"
      class="accent-primary mt-0.5 size-4"
      checked={on}
      disabled={setUp}
      onchange={() => toggle(mode)}
    />
    <span class="min-w-0">
      <b class="block text-[13.5px] font-semibold">{title}</b>
      <small class="text-muted-foreground block text-[13px]">
        {line}
        {#if chip}<span class={hint ? 'text-success font-medium' : ''}>{chip}</span>{/if}
      </small>
    </span>
  </label>
{/snippet}

<div class="space-y-4">
  {#if setUp}
    <ul class="bg-card divide-y rounded-xl border text-sm">
      {#each configured as id (id)}<li class="flex items-center gap-2 p-4">
          <CircleCheck class="text-success size-4" aria-hidden="true" />{nameOf(id)}
        </li>{/each}
    </ul>
  {:else}
    <div
      class="divide-y overflow-hidden rounded-xl border"
      role="group"
      aria-label="Ways members connect"
    >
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

    <AdvancedFold label={W.more} hint={W.moreHint}>
      <div class="flex flex-col gap-2 pt-2">
        {#each MORE_MODES as m (m.mode)}
          {@render card(m.mode, nameOf(m.mode), m.line, null, false)}
        {/each}
      </div>
    </AdvancedFold>
    {#if !modes.length}
      <p class="text-warning text-sm" role="status">Choose at least one mode to continue.</p>
    {/if}
    {#if wantsList}
      <section
        class="bg-card space-y-3 rounded-xl border p-3.5"
        aria-labelledby={`${uid}-list`}
        data-slot="sni-list"
      >
        <div>
          <h3 id={`${uid}-list`} class="text-sm font-semibold">{L.heading}</h3>
          <p class="text-muted-foreground text-xs">{L.line}</p>
        </div>
        {#if listSlug}
          {#if detail.isError && !detail.data}
            <p role="alert" class="text-destructive text-sm">
              Could not read this list. Check that it still exists or choose another.
            </p>
            <Button variant="outline" onclick={() => void detail.refetch()}>Try again</Button>
          {:else}
            <p class="text-sm font-medium">{detail.data?.family.label ?? listSlug}</p>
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
          {/if}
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
          {#if families.isError && !families.data}
            <p class="text-destructive text-sm" role="alert">Could not load existing lists.</p>
            <Button variant="outline" onclick={() => void families.refetch()}>Reload lists</Button>
          {/if}
          {#if usable.length > 0}
            <div class="flex flex-wrap gap-1.5" role="radiogroup" aria-label={L.heading}>
              {#each [['existing', L.useExisting], ['new', L.makeNew]] as const as [id, label] (id)}
                <label
                  class={cn(
                    'flex min-h-10 cursor-pointer items-center rounded-lg border px-3 text-xs has-focus-visible:ring-2 max-sm:min-h-11',
                    way === id
                      ? 'bg-primary/10 text-primary border-primary font-semibold'
                      : 'bg-card',
                  )}
                >
                  <input
                    class="sr-only"
                    name={uid + '-way'}
                    type="radio"
                    value={id}
                    checked={way === id}
                    onchange={() => (choice = id)}
                  />
                  {label}
                </label>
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
        {/if}
        {#if config.data && !config.data.config.enabled}
          <p class="text-muted-foreground text-xs">Continuing turns on SNI checks in FCP.</p>
        {/if}
        {#if makeError}<p class="text-destructive text-sm" role="alert">{makeError}</p>{/if}
      </section>
    {/if}

    {#if wantsOrigin}
      <section
        class="bg-card space-y-3 rounded-xl border p-3.5"
        aria-label={W.origin.heading}
        data-slot="origin-dns"
      >
        {#if providers.isError && !providers.data}
          <p role="alert" class="text-destructive text-sm">Could not load DNS accounts.</p>
          <Button variant="outline" onclick={() => void providers.refetch()}>
            Reload accounts
          </Button>
        {:else if providers.isPending}
          <p class="text-muted-foreground text-sm">Loading…</p>
        {:else if dnsAccounts.length === 0}
          <p class="text-sm">{W.origin.none}</p>
          <Button variant="outline" size="sm" onclick={() => (accountOpen = true)}>
            {W.origin.add}
          </Button>
        {:else}
          <OriginDnsFields
            accounts={dnsAccounts}
            current={null}
            active={wantsOrigin}
            required
            bind:accountId={origin.accountId}
            bind:zoneId={origin.zoneId}
          />
        {/if}
      </section>
    {/if}
  {/if}
</div>

<ProviderAccountDialog bind:open={accountOpen} onCreated={() => (accountOpen = false)} />
