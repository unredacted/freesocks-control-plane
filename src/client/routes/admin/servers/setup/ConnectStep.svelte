<script lang="ts">
  /** Shared by first-run setup and Add a backend. Only first run offers the
   * audited, combined consent. Adding another backend leaves both switches alone. */
  import { onDestroy, tick, untrack } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import {
    consentToManage,
    invalidateServers,
    serverTreeQuery,
    serverSummaryQuery,
  } from '@client/lib/serversApi';
  import { invalidateSni } from '@client/lib/sniApi';
  import type { BackendId } from '@shared/contracts/backends';
  import BackendConnectFields from '../components/BackendConnectFields.svelte';
  import {
    ADD_BACKEND_WORDS as W,
    TYPE_WORDS,
    checkLines,
    type ConnectionProgress,
  } from '../lib/addBackendWords';
  import { BackendConnector } from '../lib/backendConnector.svelte';
  import {
    NEW_BACKEND,
    backendPayload,
    newBackendProblem,
    slugOf,
    type BackendFormValues,
  } from '../lib/backendForm';
  import { SETUP_BACKEND_SLUG } from './setupModel';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  interface Props {
    firstRun?: boolean;
    existing?: { slug: string; name: string; backend: string } | null;
    adopted?: boolean;
    established?: boolean;
    onConnected: (r: { slug: string; backend: BackendId; adopt: boolean }) => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
    choosingOutline?: boolean;
    progress?: ConnectionProgress;
  }
  let {
    firstRun = true,
    existing = null,
    adopted = false,
    established = false,
    onConnected,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
    choosingOutline = $bindable(false),
    progress = $bindable(),
  }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const connector = new BackendConnector(qc);
  const summary = serverSummaryQuery();
  const initial = untrack(() => (firstRun ? SETUP_BACKEND_SLUG : ''));
  let v = $state<BackendFormValues>({ ...NEW_BACKEND, name: initial, slug: initial });
  let slugTyped = $state(false);
  const slug = $derived(firstRun || slugTyped ? v.slug : slugOf(v.name));
  const values = (): BackendFormValues => ({ ...v, slug });
  let advancedOpen = $state(false);
  let consent = $state(true);
  let busy = $state(false);
  let reviewing = $state(false);
  let formProblem = $state<string | null>(null);
  let consentProblem = $state(false);
  let typed = $state('');
  let closed = false;
  onDestroy(() => {
    closed = true;
    connector.reset();
  });

  const connected = $derived(
    connector.saved ? { ...connector.saved, backend: v.backend } : existing,
  );
  const connectedType = $derived(connected?.backend === 'remnawave' ? 'remnawave' : 'outline');
  const tree = serverTreeQuery(() =>
    firstRun && connected?.backend === 'remnawave' ? connected.slug : null,
  );
  const nodes = $derived(
    connector.read.phase === 'done' ? connector.read.nodes : tree.data?.nodes.length,
  );
  const mustAdopt = $derived(firstRun && connected && !established && !adopted && (nodes ?? 0) > 0);
  const testing = $derived(connector.test.phase === 'running');
  const status = $derived({
    name: v.name,
    test: connector.test,
    added: connector.added,
    read: connector.read,
    setup: 'idle' as const,
  });
  const facts = $derived(checkLines(v.backend, status));
  const panel = $derived(v.backend === 'remnawave');
  const manageOn = $derived(summary.data?.config['manage.enabled']);
  const reviewHost = $derived.by(() => {
    // Never echo credentials, paths or query strings, especially the Outline API URL.
    try {
      return new URL(panel ? v.baseUrl : v.apiUrl).host;
    } catch {
      return '';
    }
  });

  function edit() {
    if (busy || testing) return;
    reviewing = false;
    connector.reset();
  }

  async function test() {
    if (busy || testing || connected || closed) return;
    const input = values();
    formProblem = newBackendProblem(input);
    if (!input.slug.trim()) formProblem ??= 'Enter a slug under Advanced.';
    if (!formProblem && input.maxKeys.trim() && !/^[1-9]\d*$/.test(input.maxKeys.trim())) {
      formProblem = 'Enter a positive whole number for the key limit or leave it blank.';
      advancedOpen = true;
    }
    if (formProblem) {
      if ((firstRun && !input.name.trim()) || (input.name.trim() && !input.slug.trim()))
        advancedOpen = true;
      await tick();
      document.getElementById(uid + '-problem')?.focus();
      return;
    }
    try {
      backendPayload(input);
    } catch (e) {
      formProblem = (e as Error).message;
      advancedOpen = true;
      await tick();
      document.getElementById(uid + '-problem')?.focus();
      return;
    }
    reviewing = true;
    await connector.runTest(input);
  }

  async function save() {
    if (busy || connected || connector.test.phase !== 'ok') return;
    busy = true;
    const input = values();
    try {
      const saved = await connector.add(input);
      if (!saved || closed) return;
      v.apiToken = v.apiUrl = '';
      if (!firstRun) return;
      if (consent && panel) {
        try {
          await consentToManage(saved.slug);
        } catch {
          consentProblem = true;
          return;
        } finally {
          invalidateServers(qc);
          invalidateSni(qc);
        }
      }
      if (!closed && (!panel || (connector.read.phase === 'done' && !connector.read.nodes)))
        onConnected({ slug: saved.slug, backend: input.backend, adopt: false });
    } finally {
      busy = false;
    }
  }

  const forward = () => {
    if (!connected || busy || (mustAdopt && typed.trim() !== connected.slug)) return;
    onConnected({
      slug: connected.slug,
      backend: connectedType,
      adopt: !!mustAdopt || adopted,
    });
  };

  $effect(() => {
    choosingOutline = firstRun && !panel;
    progress = { type: v.backend, status, reviewing, slug: connector.saved?.slug ?? null };
    if (connected) {
      const outline = connected.backend === 'outline';
      head = mustAdopt
        ? SETUP_WORDS.adopt
        : {
            heading: busy ? 'Adding backend…' : firstRun ? 'Backend connected' : 'Backend added',
            description: outline
              ? 'Outline needs no extra setup.'
              : 'You can choose connection modes now or come back later.',
          };
      footer = {
        ...EMPTY_FOOTER,
        primary: {
          label: mustAdopt ? SETUP_WORDS.adopt.action : outline ? 'Done' : 'Choose modes',
          run: forward,
          busy,
          disabled: !!mustAdopt && typed.trim() !== connected.slug,
        },
      };
    } else if (reviewing) {
      const failed = connector.test.phase === 'failed';
      head = {
        heading: testing ? 'Testing connection…' : failed ? 'Connection failed' : 'Review backend',
        description:
          testing || failed
            ? 'Nothing has been saved.'
            : 'Check who can get new keys before you save.',
      };
      footer = {
        ...EMPTY_FOOTER,
        back: busy || testing ? null : { label: 'Back', run: edit },
        primary: {
          label: failed ? 'Test again' : testing ? 'Testing…' : 'Add backend',
          run: failed ? test : save,
          busy: busy || testing,
        },
      };
    } else {
      head = W.connect[v.backend];
      footer = { ...EMPTY_FOOTER, primary: { label: 'Test connection', run: test } };
    }
  });
</script>

<div class="space-y-4 text-sm [overflow-wrap:anywhere]">
  {#if connected && mustAdopt}
    <div class="bg-card space-y-2 rounded-xl border p-4">
      <h3 class="font-semibold">{connected.name} · {nodes} {nodes === 1 ? 'node' : 'nodes'}</h3>
      <p>{W.adoption}</p>
    </div>
    <div class="space-y-2">
      <Label for={uid + '-typed'}>Type {connected.slug} to confirm adoption</Label>
      <Input
        id={uid + '-typed'}
        bind:value={typed}
        autocomplete="off"
        spellcheck={false}
        class="font-mono"
      />
    </div>
  {:else if connected}
    <div class="bg-card divide-y rounded-xl border" data-slot="connected" role="status">
      <div class="flex flex-wrap items-center gap-2 p-4">
        <CircleCheck class="text-success size-4 shrink-0" aria-hidden="true" />
        <strong>{connected.name}</strong>
        <span class="text-muted-foreground ms-auto text-xs">{TYPE_WORDS[connectedType]}</span>
      </div>
      {#if connected.backend === 'remnawave'}
        <div class="space-y-1 p-4">
          {#if connector.read.phase === 'failed' || tree.isError}
            <p class="text-warning">
              Saved, but FCP could not read the nodes. Refresh the backend on Nodes to check again.
            </p>
          {:else if nodes !== undefined}
            <p>{nodes} {nodes === 1 ? 'node' : 'nodes'} found</p>
          {:else}
            <p>Reading nodes…</p>
          {/if}
          {#if manageOn === false}<p>Read only. You can allow changes before setup.</p>{/if}
        </div>
      {:else if facts[0]?.fact}<p class="p-4">{facts[0].fact}</p>{/if}
    </div>
  {:else if !reviewing}
    <form
      class="space-y-4"
      oninput={() => (formProblem = null)}
      onsubmit={(e) => {
        e.preventDefault();
        void test();
      }}
    >
      <BackendConnectFields
        bind:values={v}
        {slug}
        onSlug={(typed) => {
          slugTyped = true;
          v.slug = typed;
        }}
        nameIn={firstRun ? 'advanced' : 'basics'}
        bind:advancedOpen
        advancedHint={firstRun ? 'Name, slug, limits' : 'Slug, access, limits'}
      />
      {#if formProblem}<p id={uid + '-problem'} tabindex="-1" class="text-destructive" role="alert">
          {formProblem}
        </p>{/if}
      <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
    </form>
  {:else if testing}
    <p role="status" class="flex items-center gap-2">
      <LoaderCircle class="size-4 animate-spin" />Checking access to {reviewHost ||
        TYPE_WORDS[v.backend]}…
    </p>
  {:else if connector.test.phase === 'failed'}
    <div
      role="alert"
      class="bg-destructive/5 border-destructive/30 space-y-2 rounded-xl border p-4"
    >
      <p class="text-destructive font-semibold">{connector.test.error}</p>
      <p>
        {panel
          ? 'Go back to check the Remnawave panel address and API token. Make sure the token is still active.'
          : 'Go back to check the full API URL from Outline Manager and the server certificate.'}
      </p>
    </div>
  {:else}
    <div class="bg-card divide-y rounded-xl border">
      <p class="text-success flex items-center gap-2 px-4 py-3 font-semibold" role="status">
        <CircleCheck class="size-4 shrink-0" aria-hidden="true" /> Connection tested
        {#if facts[0]?.fact}
          · {facts[0].fact}{/if}
      </p>
      <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 p-4">
        <dt class="text-muted-foreground">Backend</dt>
        <dd>{v.name.trim()}</dd>
        <dt class="text-muted-foreground">Type</dt>
        <dd>{TYPE_WORDS[v.backend]}</dd>
        {#if reviewHost}<dt class="text-muted-foreground">Host</dt>
          <dd>{reviewHost}</dd>{/if}
        {#if v.name.trim() !== slug.trim()}
          <dt class="text-muted-foreground">Slug</dt>
          <dd class="font-mono">{slug.trim()}</dd>
        {/if}
        {#if !panel}
          <dt class="text-muted-foreground">WebSocket</dt>
          <dd>{v.websocketEnabled ? v.websocketDomain : 'Off'}</dd>
        {/if}
        <dt class="text-muted-foreground">New keys</dt>
        <dd>
          {!v.isActive
            ? 'Off'
            : v.allowedTierIds.length
              ? 'Selected tiers only'
              : 'Every tier'}{v.isActive && v.maxKeys ? ' · Limit ' + v.maxKeys : ''}
        </dd>
        {#if v.locationLabel.trim()}<dt class="text-muted-foreground">Location</dt>
          <dd>{v.locationLabel}</dd>{/if}
      </dl>
    </div>
    {#if firstRun && panel}
      <label class="flex cursor-pointer items-start gap-3 rounded-xl border p-4">
        <input
          type="checkbox"
          class="accent-primary mt-0.5 size-4 shrink-0"
          bind:checked={consent}
          disabled={busy}
          data-slot="manage-consent"
        />
        <span>
          <b class="block">Let FCP manage backends</b>
          <span class="text-muted-foreground mt-1 block text-[13px]">
            {consent
              ? 'Allow changes and read nodes every 10 minutes across supported backends. You can turn both off in Settings.'
              : 'Keep the current settings. Adding this backend leaves management permissions unchanged.'}
          </span>
        </span>
      </label>
    {/if}
    {#if connector.problem}<p class="text-destructive" role="alert">
        {connector.problem} Go back to edit the details or try again.
      </p>{/if}
  {/if}
  {#if consentProblem}<p role="alert" class="text-destructive">
      Backend saved. FCP could not enable management. Review access in Settings, then try again.
    </p>{/if}
</div>
