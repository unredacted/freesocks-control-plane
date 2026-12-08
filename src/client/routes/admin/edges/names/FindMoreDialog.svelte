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
  import { toast } from 'svelte-sonner';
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
  import { huntImportWords } from './lib/huntWords';
  import { lookedWords } from './lib/transportWords';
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

  type Where = { kind: 'family' | 'network'; slug: string } | null;
  let where = $state<Where>(null);
  let step = $state<'where' | 'look' | 'pick'>('where');
  let looked = $state<string | null>(null);
  let pasted = $state('');
  let busy = $state(false);

  // Opening: `?list=` / `?network=` pick where, and skip to Look.
  let wasOpen = false;
  $effect(() => {
    if (open && !wasOpen) {
      const q = router.searchParams;
      const list = q.get('list');
      const network = q.get('network');
      where = list
        ? { kind: 'family', slug: list }
        : network
          ? { kind: 'network', slug: network }
          : null;
      step = where ? 'look' : 'where';
      looked = null;
      pasted = '';
    }
    wasOpen = open;
  });

  let lists = $derived(hunt.data?.families ?? []);
  let networks = $derived(hunt.data?.networks ?? []);
  let chosen = $derived.by(() => {
    if (!where) return null;
    const w = where;
    if (w.kind === 'family') {
      const f = lists.find((l) => l.slug === w.slug);
      return { ...w, label: f?.label ?? w.slug, found: f?.candidates ?? null };
    }
    const n = networks.find((x) => x.slug === w.slug);
    return { ...w, label: n?.label ?? w.slug, found: n?.candidates ?? null };
  });
  const network = huntNetworkQuery(() =>
    where?.kind === 'network' && step === 'pick' ? where.slug : '',
  );

  const STEPS: StepDialogStep[] = [
    { id: 'where', title: 'Where to look' },
    { id: 'look', title: 'Look' },
    { id: 'pick', title: 'Pick' },
  ];
  let steps = $derived(
    STEPS.map((s) => ({
      ...s,
      summary:
        s.id === 'where' && chosen
          ? chosen.label
          : s.id === 'look' && step === 'pick'
            ? (looked ?? 'Skipped')
            : undefined,
    })),
  );
  let done = $derived(step === 'pick' ? ['where', 'look'] : step === 'look' ? ['where'] : []);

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

  async function lookAtCover() {
    if (where?.kind !== 'family') return;
    const slug = where.slug;
    const host = families.data?.families.find((f) => f.slug === slug)?.target.address ?? null;
    // An address literal has no certificate logs to read.
    const literal = !host || /^[\d.]+$/.test(host) || host.includes(':');
    const r = await run(async () => {
      const cert = await readTargetCert(slug);
      return { cert, ct: cert.ok && !literal ? await lookUpCt([host!], { family: slug }) : null };
    });
    if (!r) return;
    looked = r.cert.ok
      ? lookedWords(r.cert, r.ct)
      : (CHECK_WORDS[r.cert.code ?? ''] ?? 'The cover site could not be read.');
  }

  async function paste() {
    if (!where || pasted.trim() === '') return;
    const body =
      where.kind === 'family'
        ? { family: where.slug, text: pasted }
        : { network: where.slug, text: pasted };
    const r = await run(() => importCandidates(body));
    if (!r) return;
    looked = huntImportWords(r);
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

  const DESCRIPTION = {
    where:
      'Pick an SNI list to find more SNIs its cover site serves, or a network to find sites on it.',
    look: 'Looking is optional: what was found before is already waiting on the next step.',
    pick: 'Add the SNIs you want. Each is checked against its list’s cover site before it is used.',
  } as const;
</script>

<StepDialog
  {open}
  title="Find more SNIs"
  {steps}
  current={step}
  {done}
  onStep={(id) => (step = id as typeof step)}
  description={DESCRIPTION[step]}
  railNote="Sources are public only. Nothing found is used until you add it to an SNI list."
  running={busy}
  onBack={step === 'where' ? undefined : () => (step = step === 'pick' ? 'look' : 'where')}
  onContinue={step === 'pick'
    ? onClose
    : () => {
        step = step === 'where' ? 'look' : 'pick';
      }}
  continueLabel={step === 'pick' ? 'Done' : step === 'look' ? 'Show what was found' : 'Continue'}
  continueDisabled={step === 'where' && !where}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  {#if hunt.isPending}
    <Skeleton class="h-32 w-full" />
  {:else if hunt.isError}
    <p class="text-destructive text-sm">{sniErrorWords(codeOf(hunt.error))}</p>
  {:else if step === 'where'}
    {#if hunt.data && !hunt.data.config.enabled}
      <div class="bg-warning-soft mb-4 flex flex-wrap items-center gap-3 rounded-lg p-3 text-sm">
        <p class="min-w-0 flex-1">Finding SNIs is off, so nothing new is looked up.</p>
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
    <fieldset class="space-y-4">
      <legend class="sr-only">Where to look</legend>
      {#each [{ title: 'For an SNI list', kind: 'family' as const, items: lists }, { title: 'On a network', kind: 'network' as const, items: networks }] as group (group.kind)}
        {#if group.items.length > 0}
          <div class="space-y-2">
            <p class="text-muted-foreground text-[11px] font-semibold tracking-wide uppercase">
              {group.title}
            </p>
            {#each group.items as item (item.slug)}
              {@const on = where?.kind === group.kind && where.slug === item.slug}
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
                  onchange={() => (where = { kind: group.kind, slug: item.slug })}
                />
                <span class="min-w-0 flex-1 font-medium">{item.label}</span>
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
          No SNI list and no network yet. Make an SNI list first; its cover site is where more SNIs
          are found.
        </p>
      {/if}
    </fieldset>
  {:else if step === 'look' && chosen}
    <div class="space-y-6 text-sm">
      {#if chosen.kind === 'family'}
        <div class="space-y-2">
          <p class="font-medium">Ask its cover site and the certificate logs</p>
          <p class="text-muted-foreground">
            FCP reads the hostnames on the cover site's certificate, then the public certificate
            logs for more of them. Each one is checked against the cover site.
          </p>
          <Button size="sm" disabled={busy} onclick={lookAtCover}>Look now</Button>
        </div>
      {:else}
        <p class="text-muted-foreground">
          {chosen.found
            ? `${chosen.found.total} found on ${chosen.label} so far, ${chosen.found.ready} usable.`
            : ''}
          The top-sites search and where this network's nodes are live in SNI settings, under Finding
          SNIs.
        </p>
      {/if}
      <div class="space-y-2">
        <Label for={`${uid}-paste`} class="font-medium">Or paste hostnames, one per line</Label>
        <textarea
          id={`${uid}-paste`}
          bind:value={pasted}
          rows="4"
          spellcheck="false"
          autocapitalize="off"
          class="border-input focus-visible:ring-ring/50 w-full rounded-md border bg-transparent px-3 py-2 font-mono outline-none focus-visible:ring-3"
        ></textarea>
        <Button size="sm" variant="outline" disabled={busy || pasted.trim() === ''} onclick={paste}>
          Check them
        </Button>
      </div>
      {#if looked}
        <p class="bg-muted rounded-lg px-3 py-2" role="status">{looked}</p>
      {/if}
    </div>
  {:else if step === 'pick' && chosen}
    <div class="space-y-6 text-sm">
      {#if chosen.kind === 'network'}
        {#if network.data && network.data.groups.length > 0}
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
