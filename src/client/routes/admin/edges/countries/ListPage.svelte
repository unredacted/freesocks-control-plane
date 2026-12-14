<script lang="ts">
  /**
   * One country list (`/admin/servers/countries/lists/:id`): where it comes
   * from and when its source last confirmed it, a version waiting for you
   * (why it waits, what changed, approve or reject), the version in
   * use, fetch now or paste a new copy, where its names go, whether edge
   * addresses are checked against it and whether its SNIs are preferred for
   * members in its country (an allowlist), the version history, and a lookup.
   *
   * Props:
   *   id: string    the list's id
   *
   * All wording lives in ./listWords.ts (pure, unit-tested).
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { countryName } from '@client/lib/countries';
  import { filteredLists, listCountry } from './countryLinks';
  import { router } from '@client/stores/router.svelte';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Card, CardContent } from '@client/components/ui/card';
  import { Label } from '@client/components/ui/label';
  import { ApiCallError } from '@client/lib/api';
  import {
    countryListQuery,
    decideCountryListVersion,
    fetchCountryListNow,
    invalidateCountryLists,
    removeCountryList,
    uploadCountryList,
  } from '@client/lib/countryListsApi';
  import { UPLOAD_MAX_BYTES, type CountryListVersion } from '@shared/contracts/countryLists';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import SectionHeader from '../components/SectionHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import ListDialog from './ListDialog.svelte';
  import ListEdges from './ListEdges.svelte';
  import ListFeeds from './ListFeeds.svelte';
  import ListLookup from './ListLookup.svelte';
  import ListPrefer from './ListPrefer.svelte';
  import { countryLabel } from './words';
  import {
    countsLine,
    diffLine,
    droppedLine,
    freshnessLine,
    holdReasonWords,
    listBadge,
    listErrorWords,
    PREFER_BADGE,
    outcomeFailed,
    outcomeWords,
    REGIME_WORDS,
    sourceLine,
    STATUS_WORDS,
    versionImpact,
  } from './listWords';

  let { id }: { id: string } = $props();
  const filter = searchParam('country');
  const from = searchParam('from');
  const country = $derived(listCountry(filter.value));
  const back = $derived(
    country && from.value === 'country'
      ? {
          href: edgesPaths.country(country, { tab: 'lists' }),
          label: `Back to ${countryName(country, 'en') || country}`,
        }
      : { href: filteredLists(country), label: 'Country lists' },
  );
  const qc = useQueryClient();
  const uid = $props.id();
  const detail = countryListQuery(() => id);
  let now = $state(Date.now());
  let busy = $state(false);
  let editing = $state(false);
  let removeOpen = $state(false);
  let pasteText = $state('');
  let progress = $state<string | null>(null);
  let pasteBytes = $derived(new TextEncoder().encode(pasteText).length);

  let decisionError = $state<{ id: string; message: string } | null>(null);
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  async function run<T>(
    work: () => Promise<T>,
    done?: string,
    versionId?: string,
  ): Promise<T | null> {
    busy = true;
    try {
      const r = await work();
      if (done) toast.success(done);
      return r;
    } catch (e) {
      const message = listErrorWords(codeOf(e));
      if (versionId) decisionError = { id: versionId, message };
      else toast.error(message);
      return null;
    } finally {
      busy = false;
      progress = null;
      invalidateCountryLists(qc);
    }
  }

  async function paste() {
    if (!pasteText.trim() || pasteBytes > UPLOAD_MAX_BYTES) return;
    const r = await run(
      () =>
        uploadCountryList(id, pasteText, (sent, total) => {
          progress = total > 1 ? `Sending part ${sent} of ${total}…` : 'Sending…';
        }),
      'Pasted. FCP is reading it now.',
    );
    if (r !== null) pasteText = '';
  }

  async function decide(versionId: string, decision: 'approve' | 'reject') {
    decisionError = null;
    await run(
      () => decideCountryListVersion(id, versionId, decision),
      decision === 'approve' ? 'Version approved.' : 'Version rejected.',
      versionId,
    );
  }

  const shortCounts = (v: CountryListVersion) => countsLine(v.counts);
</script>

{#if detail.isPending}
  <p class="text-muted-foreground text-sm">Loading…</p>
{:else if detail.isError}
  <SectionHeader title="Country list" {back} />
  <p class="text-destructive text-sm">{listErrorWords(codeOf(detail.error))}</p>
  <Button variant="outline" onclick={() => detail.refetch()}>Try again</Button>
{:else if detail.data}
  {@const l = detail.data.list}
  {@const badge = listBadge(l)}
  <SectionHeader
    class="[overflow-wrap:anywhere] [&_button]:max-sm:min-h-11"
    title={l.label}
    description={`${countryLabel(l.country)} · ${REGIME_WORDS[l.regime].label}`}
    {back}
  >
    {#snippet badges()}
      <Badge variant={badge.tone}>{badge.label}</Badge>
      {#if l.preferNames}<Badge variant="secondary">{PREFER_BADGE}</Badge>{/if}
    {/snippet}
    {#snippet actions()}
      <Button size="sm" variant="outline" disabled={busy} onclick={() => (editing = true)}>
        Edit
      </Button>
      <Button
        size="sm"
        variant="ghost"
        class="text-destructive"
        disabled={busy}
        onclick={() => (removeOpen = true)}
      >
        Remove
      </Button>
    {/snippet}
  </SectionHeader>

  {#if l.held}
    {@const h = l.held}
    {@const impact = versionImpact(detail.data)}
    <Card class="mt-4 gap-0 border-warning/40 py-0">
      <CardContent class="space-y-3 px-4 py-4 text-sm sm:px-5">
        <div class="flex flex-wrap items-baseline justify-between gap-2">
          <h2 class="text-base font-semibold">{l.active ? 'Pending update' : 'First version'}</h2>
          <span class="text-muted-foreground text-[13px]">
            {h.source === 'fetch' ? 'Fetched' : 'Pasted'}
            {relativeTime(h.at, now)}
          </span>
        </div>
        <div class="bg-muted space-y-1 rounded-lg px-3 py-2">
          <p class="font-medium">{countsLine(h.counts)}</p>
          {#if diffLine(h.diff)}<p>{diffLine(h.diff)}</p>{/if}
          {#if droppedLine(h.counts)}<p>{droppedLine(h.counts)}</p>{/if}
        </div>
        <ul class="list-disc space-y-1 ps-5">
          {#each h.heldReasons as r (r)}<li>{holdReasonWords(r)}</li>{/each}
        </ul>
        {#if h.samples.length > 0}
          <div>
            <p class="text-muted-foreground">Lines it could not use, for example:</p>
            <ul class="font-mono text-xs">
              {#each h.samples as s, i (i)}<li class="break-all">{s}</li>{/each}
            </ul>
          </div>
        {/if}
        <div class="border-t pt-3 space-y-1">
          <p>{impact.version}</p>
          <p class="text-muted-foreground">{impact.effect}</p>
        </div>
        {#if decisionError?.id === h.id}<p role="alert" class="text-destructive">
            {decisionError.message}
          </p>{/if}
        <div class="flex flex-wrap gap-2 pt-1 [&_button]:max-sm:min-h-11 [&_button]:max-sm:flex-1">
          <Button size="sm" disabled={busy} onclick={() => void decide(h.id, 'approve')}>
            Approve version
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onclick={() => void decide(h.id, 'reject')}
          >
            Reject version
          </Button>
        </div>
      </CardContent>
    </Card>
  {/if}

  {#if l.active}
    <Card class="mt-4 gap-0 py-0">
      <CardContent class="space-y-2 px-4 py-4 text-sm [overflow-wrap:anywhere] sm:px-5">
        <h2 class="text-base font-medium">In use</h2>
        <p>{countsLine(l.active.counts)}</p>
        {#if diffLine(l.active.diff)}
          <p class="text-muted-foreground">{diffLine(l.active.diff)}</p>
        {/if}
        {#if droppedLine(l.active.counts)}
          <p class="text-muted-foreground">{droppedLine(l.active.counts)}</p>
        {/if}
        <p class="text-muted-foreground">
          Read {relativeTime(l.active.at, now)}{l.active.byPerson ? ', approved by an admin' : ''}.
        </p>
      </CardContent>
    </Card>
  {/if}

  {#if detail.data.versions.length > 0}
    <Card class="mt-4 gap-0 py-0">
      <CardContent class="px-4 py-4 text-sm sm:px-5">
        <h2 class="mb-2 text-base font-medium">Versions</h2>
        <ul class="divide-y rounded-md border" aria-label="Versions">
          {#each detail.data.versions as v (v.id)}
            <li class="flex flex-wrap items-baseline justify-between gap-2 p-3">
              <span class="min-w-0 flex-1">
                <span class="font-medium">{STATUS_WORDS[v.status]}</span>
                <span class="text-muted-foreground">
                  {relativeTime(v.at, now)}, {v.source === 'fetch' ? 'fetched' : 'pasted'}.
                  {shortCounts(v)}
                </span>
              </span>
            </li>
          {/each}
        </ul>
      </CardContent>
    </Card>
  {/if}

  <Card class="mt-4 gap-0 py-0">
    <CardContent class="space-y-2 px-4 py-4 text-sm [overflow-wrap:anywhere] sm:px-5">
      <h2 class="text-base font-medium">Source</h2>
      <p>{sourceLine(l)} {freshnessLine(l, detail.data.staleDays, now)}</p>
      {#if l.networks.length > 0}
        <p class="text-muted-foreground">
          Covers the networks {l.networks.map((n) => `AS${n}`).join(', ')}.
        </p>
      {/if}
      {#if l.lastFetch}
        <p
          class={outcomeFailed(l.lastFetch.outcome) ? 'text-destructive' : 'text-muted-foreground'}
        >
          Last read {relativeTime(l.lastFetch.at, now)}: {outcomeWords(l.lastFetch.outcome)}
        </p>
      {/if}
      {#if l.busy}
        <p class="text-muted-foreground">Reading it now…</p>
      {/if}
      {#if l.source.kind === 'url'}
        <Button
          size="sm"
          disabled={busy || !!l.busy}
          onclick={() => void run(() => fetchCountryListNow(id), 'Fetching it now.')}
        >
          Fetch now
        </Button>
      {:else}
        <form
          class="space-y-2 pt-2"
          onsubmit={(e) => {
            e.preventDefault();
            void paste();
          }}
        >
          <Label for={`${uid}-paste`}>Paste a new copy</Label>
          <textarea
            id={`${uid}-paste`}
            bind:value={pasteText}
            rows="6"
            class="border-input bg-background w-full rounded-md border px-3 py-2 font-mono text-xs"
            placeholder="example.com&#10;*.example.org&#10;192.0.2.0/24"
            autocapitalize="off"
            spellcheck={false}></textarea>
          <p class="text-muted-foreground text-xs">
            One hostname, wildcard, address or range per line. Lines starting with # are skipped. At
            most 4 MB. Give a larger list an address instead.
          </p>
          {#if pasteBytes > UPLOAD_MAX_BYTES}
            <p class="text-destructive text-xs">That is more than 4 MB.</p>
          {/if}
          <Button
            type="submit"
            size="sm"
            disabled={busy || !!l.busy || !pasteText.trim() || pasteBytes > UPLOAD_MAX_BYTES}
          >
            {progress ?? 'Send'}
          </Button>
        </form>
      {/if}
    </CardContent>
  </Card>

  <section aria-label="Evidence" class="mt-6">
    <h2 class="text-lg font-semibold">Evidence</h2>
    <p class="text-muted-foreground mt-1 text-sm">
      Only enabled, fresh lists provide evidence. A match alone cannot confirm reachability.
    </p>
    {#if l.regime === 'allowlist'}
      <ListEdges list={l} switchOn={detail.data.enabled} counts={detail.data.edges} />
    {/if}
    <ListFeeds list={l} />
  </section>
  <section aria-label="Member preferences" class="mt-6">
    <h2 class="text-lg font-semibold">Member preferences</h2>
    {#if l.regime === 'allowlist'}
      <ListPrefer
        list={l}
        listsOn={detail.data.enabled}
        preferSwitch={detail.data.preferSwitch}
        counts={detail.data.prefer}
      />
    {:else}
      <p class="text-muted-foreground mt-1 text-sm">
        A blocklist can cancel a matching allowlist preference. It cannot give an SNI priority.
      </p>
    {/if}
  </section>

  <ListLookup />

  <ListDialog bind:open={editing} list={l} defaultFetchHours={l.fetchEveryHours} />
  <ConfirmDialog
    bind:open={removeOpen}
    title={`Remove the list ${l.label}?`}
    body={l.preferNames
      ? 'Its versions and history go too. Its SNIs are no longer preferred for members in its country.'
      : 'Its versions and history go too. Nothing that members get changes.'}
    confirmLabel="Remove list"
    danger
    onConfirm={async () => {
      const r = await run(() => removeCountryList(id), 'List removed.');
      if (r !== null) router.navigate(back.href);
    }}
  />
{/if}
