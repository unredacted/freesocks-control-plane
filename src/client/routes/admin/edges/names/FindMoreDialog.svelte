<script lang="ts">
  /**
   * Find more SNIs (`?find=1` over the SNIs tab; docs/edges.md "Finding
   * names"), one step at a time:
   *
   *   Where   an SNI list (the usual: more SNIs its cover site serves) or a
   *           network (sites whose every address is on it); `?list=` or
   *           `?network=` picks one and opens on Look
   *   Look    for a list: read its cover site's certificate and public
   *           certificate logs; for either: paste hostnames. Looking is
   *           optional, what was found before is already there
   *   Pick    what was found (HuntTable): add picked SNIs to a list, ignore
   *           the rest; on a network, make an SNI list from a site's address
   *
   * Sources are public only, and nothing found is used until it is added to an
   * SNI list, where it is checked like any other. Closing changes nothing.
   *
   * Props:
   *   open      shown
   *   onClose   closed (the page drops `?find=`, `?list=`, `?network=`)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { Button } from '@client/components/ui/button';
  import { Label } from '@client/components/ui/label';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import {
    familiesQuery,
    huntNetworkQuery,
    huntQuery,
    importCandidates,
    invalidateSni,
    lookUpCt,
    patchSniConfig,
    readTargetCert,
  } from '@client/lib/sniApi';
  import { router } from '@client/stores/router.svelte';
  import { cn } from '@client/lib/utils';
  import StepDialog from '../../servers/ui/StepDialog.svelte';
  import type { StepDialogStep } from '../../servers/ui/parts';
  import AddSniListDialog from './AddSniListDialog.svelte';
  import HuntTable from './HuntTable.svelte';
  import type { AddListFrom } from './lib/addList';
  import { discoveryWords } from './lib/huntWords';
  import { CHECK_WORDS, sniErrorWords } from './lib/words';

  let { open, onClose }: { open: boolean; onClose: () => void } = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const hunt = huntQuery();
  // The lists' cover sites (the hunt overview names the lists only).
  const families = familiesQuery();
  // Every list on a network is a place to add what was found there, whether or
  // not the search has found anything for it yet (the network answer only
  // names lists with something found).
  const onNetwork = (net: string) =>
    (families.data?.families ?? [])
      .filter((f) => f.network?.slug === net)
      .map((f) => ({ slug: f.slug, label: f.label }));

  type Where = { kind: 'family'; slug: string } | { kind: 'network'; slug: string } | null;
  let where = $state<Where>(null);
  let step = $state<'where' | 'look' | 'pick'>('where');
  let looked = $state<string | null>(null);
  let pasted = $state('');
  let busy = $state(false);
  let failure = $state('');
  let searching = $state(false);
  let retryCover = $state(false);
  function clearResult() {
    failure = '';
    looked = null;
    retryCover = false;
  }
  function choose(next: Where) {
    clearResult();
    where = next;
  }

  // Opening: `?list=` / `?network=` pick where, and skip to Look.
  let wasOpen = false;
  // Ignore late results if the dialog was closed and reopened on another list.
  let session = 0;
  $effect(() => {
    if (!open && wasOpen) {
      session++;
      searching = false;
      busy = false;
    }
    if (open && !wasOpen) {
      session++;
      const q = router.searchParams;
      const list = q.get('list');
      const network = q.get('network');
      where = list
        ? { kind: 'family', slug: list }
        : network
          ? { kind: 'network', slug: network }
          : null;
      step = where ? 'look' : 'where';
      clearResult();
      pasted = '';
    }
    wasOpen = open;
  });

  let lists = $derived(hunt.data?.families ?? []);
  let networks = $derived(hunt.data?.networks ?? []);
  // A discovery link may predate the list's rename.
  let chosen = $derived.by(() => {
    if (!where) return null;
    const w = where;
    if (w.kind === 'family') {
      const current = families.data?.families.find(
        (f) => f.slug === w.slug || f.formerSlugs?.includes(w.slug),
      );
      const slug = current?.slug ?? w.slug;
      const f = lists.find((l) => l.slug === slug);
      return {
        ...w,
        slug,
        cover: current?.target.address,
        label: f?.label ?? current?.label ?? w.slug,
        found: f?.candidates ?? null,
      };
    }
    const n = networks.find((x) => x.slug === w.slug);
    return { ...w, label: n?.label ?? w.slug, found: n?.candidates ?? null };
  });
  const missing = $derived(
    step !== 'where' && chosen?.kind === 'family' && families.isSuccess && !chosen.cover,
  );
  const network = huntNetworkQuery(() =>
    open && where?.kind === 'network' && step === 'pick' ? where.slug : '',
  );

  const STEPS: StepDialogStep[] = [
    { id: 'where', title: 'Choose a list or network' },
    { id: 'look', title: 'Find names' },
    { id: 'pick', title: 'Review names' },
  ];
  let steps = $derived(
    STEPS.map((s) => ({
      ...s,
      summary:
        s.id === 'where' && chosen
          ? chosen.label
          : s.id === 'look' && step === 'pick'
            ? looked
              ? 'Search requested'
              : 'Previous results'
            : undefined,
    })),
  );
  let done = $derived(step === 'pick' ? ['where', 'look'] : step === 'look' ? ['where'] : []);

  async function run<T>(work: () => Promise<T>): Promise<T | null> {
    const start = session;
    clearResult();
    busy = true;
    try {
      return await work();
    } catch (e) {
      if (start === session) failure = sniErrorWords(codeOf(e));
      return null;
    } finally {
      if (start === session) busy = false;
      invalidateSni(qc);
    }
  }

  async function lookAtCover() {
    if (busy || chosen?.kind !== 'family' || !chosen.cover) return;
    const slug = chosen.slug;
    const start = session;
    searching = true;
    const host = chosen.cover;
    // An address literal has no certificate logs to read.
    const literal = /^[\d.]+$/.test(host) || host.includes(':');
    const r = await run(async () => {
      const cert = await readTargetCert(slug);
      return { cert, ct: cert.ok && !literal ? await lookUpCt([host], { family: slug }) : null };
    });
    if (start !== session) return;
    searching = false;
    if (!r) {
      retryCover = true;
      return;
    }
    if (!r.cert.ok) {
      retryCover = true;
      failure = CHECK_WORDS[r.cert.code ?? ''] ?? 'The cover site could not be read.';
      return;
    }
    const logs = !r.ct
      ? ''
      : r.ct.queued > 0
        ? ' Certificate logs are being read too.'
        : ' Certificate logs were read this week.';
    looked = `Certificate · ${r.cert.listed} listed. ${discoveryWords(r.cert)}${logs}`;
  }

  async function paste() {
    if (busy || !chosen || missing || pasted.trim() === '') return;
    const start = session;
    const body =
      chosen.kind === 'family'
        ? { family: chosen.slug, text: pasted }
        : { network: chosen.slug, text: pasted };
    const r = await run(() => importCandidates(body));
    if (!r || start !== session) return;
    looked = discoveryWords(r) + ' Your SNI list is unchanged.';
    pasted = '';
  }

  // A network's site as a new SNI list: the one dialog, prefilled.
  let listOpen = $state(false);
  let from = $state<AddListFrom>({ kind: 'site' });
  function startList(best: string) {
    if (where?.kind !== 'network') return;
    from = {
      kind: 'site',
      prefill: { coverSite: best, port: 443, requireH2: true, network: where.slug },
    };
    listOpen = true;
  }

  const off = $derived(hunt.data && !hunt.data.config.enabled);
  const description = $derived(
    missing
      ? 'Choose an existing list to continue.'
      : step === 'where'
        ? 'Choose a list to find names for its cover site, or a network to find possible cover sites.'
        : step === 'pick'
          ? 'Select names to add to a list. Each name must pass the list’s checks before members can use it.'
          : chosen?.found?.total
            ? `${chosen.found.ready} usable of ${chosen.found.total} found. Review these results or check more names.`
            : 'Search results stay separate from the names members use.',
  );
</script>

<StepDialog
  {open}
  title="Find more SNIs"
  {steps}
  current={step}
  {done}
  onStep={busy ? undefined : (id) => (step = id as typeof step)}
  heading={step === 'where'
    ? undefined
    : `${step === 'pick' ? 'Review names' : 'Find names'} · ${chosen?.label ?? ''}`}
  {description}
  railNote="Searches use public sources. Nothing changes for members until you add names to a list."
  onBack={busy || step === 'where' ? undefined : () => (step = step === 'pick' ? 'look' : 'where')}
  onContinue={step === 'pick'
    ? onClose
    : () => {
        step = step === 'where' ? 'look' : 'pick';
      }}
  continueLabel={step === 'pick' ? 'Done' : step === 'look' ? 'Review results' : 'Continue'}
  continueDisabled={busy ||
    !hunt.data ||
    (step === 'where' && !where) ||
    (step !== 'where' && chosen?.kind === 'family' && (!families.isSuccess || missing))}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  {#if off && step !== 'pick'}
    <div class="bg-warning-soft mb-4 flex flex-wrap items-center gap-3 rounded-lg p-3 text-sm">
      <p class="min-w-0 flex-1">
        Discovery is off. You can queue names and review previous results.
      </p>
      <Button
        size="sm"
        variant="outline"
        disabled={busy}
        onclick={() => void run(() => patchSniConfig({ hunt: { enabled: true } }))}
      >
        Turn it on
      </Button>
    </div>
  {/if}
  {#if failure && !retryCover}
    <p class="text-destructive mb-3 text-sm" role="alert">{failure}</p>
  {/if}
  {#if hunt.isPending}
    <Skeleton class="h-32 w-full" />
  {:else if hunt.isError}
    <p class="text-destructive text-sm" role="alert">
      Could not load lists and networks. {sniErrorWords(codeOf(hunt.error))}
    </p>
    <Button variant="outline" onclick={() => hunt.refetch()}>Retry</Button>
  {:else if step !== 'where' && chosen?.kind === 'family' && families.isError}
    <p role="alert" class="mb-3 text-sm">Could not load the cover site.</p>
    <Button variant="outline" onclick={() => families.refetch()}>Retry</Button>
  {:else if step === 'where'}
    <fieldset class="space-y-4">
      <legend class="sr-only">Where to look</legend>
      {#each [{ title: 'For an SNI list', kind: 'family' as const, items: lists }, { title: 'On a network', kind: 'network' as const, items: networks }] as group (group.kind)}
        {#if group.items.length > 0}
          <div class="space-y-2">
            <p class="text-muted-foreground text-[11px] font-semibold tracking-wide uppercase">
              {group.title}
            </p>
            {#each group.items as item (item.slug)}
              {@const on = chosen?.kind === group.kind && chosen.slug === item.slug}
              <label
                class={cn(
                  'flex cursor-pointer items-center gap-3 rounded-lg border px-3 py-2.5 text-sm',
                  on ? 'border-primary bg-primary/5' : 'hover:bg-accent/50',
                )}
              >
                <input
                  type="radio"
                  name={`${uid}-where`}
                  class="accent-primary"
                  checked={on}
                  onchange={() => choose({ kind: group.kind, slug: item.slug })}
                />
                <span class="min-w-0 flex-1 font-medium [overflow-wrap:anywhere]">
                  {item.label}
                  {#if group.kind === 'family'}
                    <span class="text-muted-foreground block text-xs font-normal">
                      {families.data?.families.find((f) => f.slug === item.slug)?.target.address ??
                        ''}
                    </span>
                  {/if}
                </span>
                <span class="text-muted-foreground text-xs">
                  {item.candidates.ready} usable of {item.candidates.total} found
                </span>
              </label>
            {/each}
          </div>
        {/if}
      {/each}
      {#if lists.length === 0 && networks.length === 0}
        <p class="text-muted-foreground text-sm">
          Create a list with a cover site before searching for names.
        </p>
        <Button
          onclick={() => {
            from = { kind: 'site' };
            listOpen = true;
          }}
        >
          New SNI list
        </Button>
      {/if}
    </fieldset>
  {:else if missing}
    <p role="alert" class="mb-3 text-sm">This SNI list no longer exists.</p>
    <Button
      onclick={() => {
        choose(null);
        step = 'where';
      }}
    >
      Choose another list
    </Button>
  {:else if step === 'look' && chosen}
    <div class="space-y-4 text-sm max-sm:[&_button:not([role=checkbox])]:min-h-11">
      {#if chosen.kind === 'family'}
        <div class="space-y-2">
          <p class="font-medium">Search the cover site</p>
          <p class="font-mono text-sm [overflow-wrap:anywhere]">{chosen.cover}</p>
          <p class="text-muted-foreground">
            Read the site’s certificate. For hostnames, also search public certificate logs.
          </p>
          {#if failure && retryCover}
            <p role="alert" class="bg-warning-soft rounded-lg p-3">
              {failure} Check the cover site and retry, or paste names below.
            </p>
          {/if}
          <Button
            size="sm"
            disabled={off || families.isPending}
            aria-disabled={busy}
            onclick={lookAtCover}
          >
            {searching ? 'Searching…' : retryCover ? 'Try again' : 'Search now'}
          </Button>
        </div>
      {:else}
        <p class="text-muted-foreground">
          Check names against this network. To configure the top-sites search, open Finding SNIs in
          SNI settings.
        </p>
      {/if}
      {#if looked}
        <p class="bg-primary/5 rounded-lg border border-primary/20 px-3 py-2" role="status">
          {looked}
        </p>
      {/if}
      <div class="space-y-2">
        <Label for={`${uid}-paste`} class="font-medium">
          {chosen.kind === 'family' ? 'Or paste' : 'Paste'} hostnames, one per line
        </Label>
        <textarea
          id={`${uid}-paste`}
          bind:value={pasted}
          disabled={busy}
          rows="3"
          spellcheck="false"
          autocapitalize="off"
          class="border-input focus-visible:ring-ring/50 w-full rounded-md border bg-transparent px-3 py-2 font-mono outline-none focus-visible:ring-3"
        ></textarea>
        <Button size="sm" variant="outline" disabled={busy || pasted.trim() === ''} onclick={paste}>
          {off ? 'Queue for later' : 'Check them'}
        </Button>
      </div>
    </div>
  {:else if step === 'pick' && chosen}
    <div class="space-y-4 text-sm max-sm:[&_button:not([role=checkbox])]:min-h-11">
      {#if chosen.kind === 'network'}
        {#if network.isError}
          <p role="alert">Could not load possible cover sites.</p>
          <Button variant="outline" onclick={() => network.refetch()}>Retry</Button>
        {:else if network.data && network.data.groups.length > 0}
          <div class="space-y-2">
            <p class="font-medium">Possible cover sites, by address</p>
            <ul class="divide-y rounded-lg border" aria-label="Sites by address">
              {#each network.data.groups.slice(0, 8) as g (g.address)}
                <li class="flex flex-wrap items-center gap-3 px-3 py-2">
                  <span class="min-w-0 flex-1">
                    <span class="block font-mono">{g.address}</span>
                    <span class="text-muted-foreground">
                      {g.passing} of {g.names} usable, such as
                      <span class="font-mono">{g.best}</span>
                    </span>
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={g.passing === 0}
                    onclick={() => startList(g.best)}
                  >
                    Make an SNI list here
                  </Button>
                </li>
              {/each}
            </ul>
          </div>
        {/if}
        <HuntTable kind="network" slug={chosen.slug} families={onNetwork(chosen.slug)} />
      {:else}
        <HuntTable
          kind="family"
          slug={chosen.slug}
          families={[{ slug: chosen.slug, label: chosen.label }]}
        />
      {/if}
    </div>
  {/if}
</StepDialog>

<AddSniListDialog bind:open={listOpen} {from} />
