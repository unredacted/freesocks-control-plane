<script lang="ts">
  /**
   * Add a backend, from Nodes ("+ Backend", `?add=backend`): a StepDialog in
   * three steps (../lib/addBackendWords.ts).
   *
   *   Connect        the type on the rail's toggle, a name, the address and its
   *                  secret; the slug, the place members see, the map, priority,
   *                  the key cap, tiers, Prometheus and Active under Advanced
   *                  (the same logic as the editor under Settings, Backends:
   *                  ../lib/backendForm.ts)
   *   Check          tests the connection, then "Add backend" saves it and
   *                  reads its nodes once
   *   Set up modes   a Remnawave panel only: the setup form (./SetupForm.svelte),
   *                  which turns changes from here on after one line when they
   *                  are off; "Skip for now" leaves it for its card's Set up
   *
   * Closing never undoes anything: a backend once added stays, and a setup
   * run keeps going.
   *
   * Props:
   *   open: boolean (bindable)
   *   accounts: OriginAccount[]               DNS accounts for node hostnames (the setup form)
   *   onDone?: (slug: string | null) => void  closed; the slug of what was added, if anything
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import Circle from '@lucide/svelte/icons/circle';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { apiClient } from '@client/lib/api';
  import { apiErrorMessage } from '@client/lib/errors';
  import { adminTiersQuery, queryKeys } from '@client/lib/queries';
  import { invalidateServers, refreshServer, serverKeys, setupQuery } from '@client/lib/serversApi';
  import { cn } from '@client/lib/utils';
  import { BackendServerAdmin } from '../../../../../shared/contracts/admin';
  import type { BackendId } from '../../../../../shared/contracts/backends';
  import AdvancedFold from '../ui/AdvancedFold.svelte';
  import StepDialog from '../ui/StepDialog.svelte';
  import {
    ADD_BACKEND_WORDS as W,
    TYPE_WORDS,
    addBackendSteps,
    checkLines,
    type AddBackendState,
    type AddBackendStep,
  } from '../lib/addBackendWords';
  import {
    NEW_BACKEND,
    TestResponse,
    advancedChanged,
    backendPayload,
    newBackendProblem,
    slugOf,
    testBody,
    type BackendFormValues,
  } from '../lib/backendForm';
  import type { OriginAccount } from '../lib/setupChange';
  import { shapeWords } from '../lib/words';
  import SetupForm from './SetupForm.svelte';

  interface Props {
    open: boolean;
    accounts: OriginAccount[];
    onDone?: (slug: string | null) => void;
  }
  let { open = $bindable(false), accounts, onDone }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const tiers = adminTiersQuery();

  let v = $state<BackendFormValues>({ ...NEW_BACKEND });
  // The slug follows the name until it is typed under Advanced.
  let slugTyped = $state(false);
  const slug = $derived(slugTyped ? v.slug : slugOf(v.name));
  let advancedOpen = $state(false);
  let step = $state<AddBackendStep>('connect');
  let problem = $state<string | null>(null);
  const fresh = (): AddBackendState => ({
    name: '',
    test: { phase: 'idle' },
    added: 'no',
    read: { phase: 'idle' },
    setup: 'idle',
  });
  let s = $state<AddBackendState>(fresh());
  let added = $state<{ slug: string; name: string } | null>(null);

  // Opened again after a close: a blank form. `session` counts the openings, so a
  // request still in flight from an earlier opening finishes (the backend is
  // added, caches refresh) without writing into the new form.
  let wasOpen = false;
  let session = 0;
  $effect(() => {
    if (open && !wasOpen) {
      session += 1;
      v = { ...NEW_BACKEND };
      slugTyped = false;
      advancedOpen = false;
      step = 'connect';
      problem = null;
      s = fresh();
      added = null;
    }
    wasOpen = open;
  });

  const values = (): BackendFormValues => ({ ...v, slug });
  const changed = $derived(advancedChanged(values()));
  const accessTiers = $derived((tiers.data ?? []).filter((t) => t.backend === v.backend));
  const steps = $derived(addBackendSteps(v.backend, { ...s, name: v.name }));

  // --- Check: reach, add, read
  async function runTest() {
    const body = testBody(values());
    if ('error' in body) {
      s.test = { phase: 'failed', error: body.error as string };
      return;
    }
    const mine = session;
    s.test = { phase: 'running' };
    try {
      const r = await apiClient.post(
        '/api/v1/admin/backend-servers/test-connection',
        body,
        TestResponse,
      );
      if (mine !== session) return;
      s.test = r.ok ? { phase: 'ok', keyCount: r.keyCount } : { phase: 'failed', error: r.error };
    } catch (e) {
      if (mine !== session) return;
      s.test = { phase: 'failed', error: apiErrorMessage(e) };
    }
  }

  async function add() {
    const mine = session;
    const backend = v.backend;
    s.added = 'running';
    let saved: { slug: string; name: string };
    try {
      saved = await apiClient.post(
        '/api/v1/admin/backend-servers',
        { backend, ...backendPayload(values()) },
        BackendServerAdmin,
      );
      void qc.invalidateQueries({ queryKey: queryKeys.adminBackendServers });
    } catch (e) {
      if (mine !== session) return;
      s.added = 'failed';
      problem = apiErrorMessage(e);
      return;
    }
    const current = mine === session;
    if (current) {
      added = { slug: saved.slug, name: saved.name };
      s.added = 'yes';
    }
    if (backend !== 'remnawave') {
      invalidateServers(qc);
      return;
    }
    if (current) s.read = { phase: 'running' };
    try {
      const tree = await refreshServer(saved.slug);
      qc.setQueryData(serverKeys.tree(saved.slug), tree);
      if (mine === session) s.read = { phase: 'done', nodes: tree.nodes.length };
    } catch {
      if (mine === session) s.read = { phase: 'failed' };
    } finally {
      invalidateServers(qc);
    }
  }

  function toCheck() {
    problem = newBackendProblem(values());
    if (problem) return;
    // Back from a failed add: the next press of Add backend tries again.
    if (s.added === 'failed') s.added = 'no';
    try {
      backendPayload(values());
    } catch (e) {
      problem = (e as Error).message;
      advancedOpen = true;
      return;
    }
    step = 'check';
    if (s.test.phase !== 'ok') void runTest();
  }

  // --- Set up modes
  const setup = setupQuery(() => (step === 'setup' && added ? added.slug : null));
  let form = $state<ReturnType<typeof SetupForm> | null>(null);
  let formReady = $state(false);
  let formBusy = $state(false);
  const setupRunning = $derived(setup.data?.running ?? false);
  const setupDone = $derived(!!setup.data?.exists && setup.data.state === 'ready' && !setupRunning);
  $effect(() => {
    s.setup = setupDone ? 'done' : setupRunning || formBusy ? 'running' : 'idle';
  });

  function close() {
    open = false;
  }
  function onOpenChange(next: boolean) {
    if (!next) onDone?.(added?.slug ?? null);
  }

  // --- the footer of each step
  const heading = $derived(
    step === 'connect'
      ? W.connect[v.backend].heading
      : step === 'check'
        ? W.check.heading
        : W.setup.heading,
  );
  const description = $derived(
    step === 'connect'
      ? W.connect[v.backend].description
      : step === 'check'
        ? W.check.description
        : W.setup.description,
  );
  const lines = $derived(checkLines(v.backend, s));
  const checkDone = $derived(
    s.added === 'yes' &&
      (v.backend !== 'remnawave' || s.read.phase === 'done' || s.read.phase === 'failed'),
  );

  const primary = $derived.by(
    (): { label: string; run: () => void; disabled: boolean; busy: boolean } => {
      if (step === 'connect')
        return { label: 'Continue', run: toCheck, disabled: false, busy: false };
      if (step === 'check') {
        if (s.added !== 'yes')
          return {
            label: 'Add backend',
            run: () => void add(),
            disabled: s.test.phase !== 'ok',
            busy: s.added === 'running',
          };
        if (v.backend !== 'remnawave')
          return { label: 'Done', run: close, disabled: false, busy: false };
        return {
          label: 'Continue',
          run: () => (step = 'setup'),
          disabled: !checkDone,
          busy: s.read.phase === 'running',
        };
      }
      if (setupDone) return { label: 'See its nodes', run: close, disabled: false, busy: false };
      return {
        label: 'Set up',
        run: () => form?.request(),
        disabled: !formReady,
        busy: formBusy || setupRunning,
      };
    },
  );

  // Back to Connect until the backend is added (a failed add included: on a
  // phone the step rail is not clickable, so Back is the only way to fix a field).
  const back = $derived(
    step === 'check' && (s.added === 'no' || s.added === 'failed')
      ? () => (step = 'connect')
      : undefined,
  );
  const typeMode = $derived(
    step === 'connect' && !added
      ? {
          label: 'Backend type',
          options: (['remnawave', 'outline'] as BackendId[]).map((id) => ({
            id,
            label: TYPE_WORDS[id],
          })),
          value: v.backend,
          onChange: (id: string) => {
            v.backend = id as BackendId;
            s.test = { phase: 'idle' };
            problem = null;
          },
        }
      : undefined,
  );

  // Anything typed in Connect invalidates the last test.
  $effect(() => {
    void v.backend;
    void v.baseUrl;
    void v.apiToken;
    void v.apiUrl;
    void v.websocketEnabled;
    void v.websocketDomain;
    if (!added) s.test = { phase: 'idle' };
  });

  const LINE_ICON = {
    done: CircleCheck,
    bad: CircleX,
    running: LoaderCircle,
    todo: Circle,
  } as const;
  const LINE_LOOK = {
    done: 'text-success',
    bad: 'text-destructive',
    running: 'text-info animate-spin',
    todo: 'text-muted-foreground/60',
  } as const;
</script>

<StepDialog
  bind:open
  {onOpenChange}
  title={W.title}
  {steps}
  current={step}
  done={s.setup === 'done' ? ['setup'] : []}
  onStep={added ? undefined : (id) => (step = id as AddBackendStep)}
  mode={typeMode}
  {heading}
  {description}
  railNote={added ? W.addedNote : W.railNote}
  running={setupRunning}
  onBack={back}
  onContinue={primary.run}
  continueLabel={primary.label}
  continueDisabled={primary.disabled}
  continueBusy={primary.busy}
>
  {#snippet footerActions()}
    {#if step === 'check' && s.test.phase === 'failed' && s.added === 'no'}
      <Button variant="outline" onclick={() => void runTest()}>Test again</Button>
    {:else if step === 'setup' && !setupDone && !setupRunning}
      <Button variant="ghost" onclick={close}>Skip for now</Button>
    {/if}
  {/snippet}

  {#if step === 'connect'}
    <form
      class="space-y-4"
      onsubmit={(e) => {
        e.preventDefault();
        toCheck();
      }}
    >
      <div class="space-y-1.5">
        <Label for={`${uid}-name`}>Name</Label>
        <Input id={`${uid}-name`} bind:value={v.name} placeholder="eu-1" autocomplete="off" />
        <p class="text-muted-foreground text-xs">What this page calls it. Members never see it.</p>
      </div>
      {#if v.backend === 'remnawave'}
        <div class="space-y-1.5">
          <Label for={`${uid}-url`}>Panel address</Label>
          <Input
            id={`${uid}-url`}
            bind:value={v.baseUrl}
            placeholder="https://panel.example.org"
            autocomplete="off"
            class="font-mono"
          />
        </div>
        <div class="space-y-1.5">
          <Label for={`${uid}-token`}>API token</Label>
          <Input
            id={`${uid}-token`}
            type="password"
            bind:value={v.apiToken}
            autocomplete="off"
            class="font-mono"
          />
          <p class="text-muted-foreground text-xs">
            In the panel under Settings, API tokens. Kept by FCP, never shown again.
          </p>
        </div>
      {:else}
        <div class="space-y-1.5">
          <Label for={`${uid}-api`}>API URL</Label>
          <Input
            id={`${uid}-api`}
            type="password"
            bind:value={v.apiUrl}
            placeholder="https://host:port/secret"
            autocomplete="off"
            class="font-mono"
          />
          <p class="text-muted-foreground text-xs">
            The Outline Manager URL, secret part included. Its certificate must be valid.
          </p>
        </div>
        <label class="flex items-center gap-3 text-sm">
          <Checkbox
            checked={v.websocketEnabled}
            onCheckedChange={(c) => (v.websocketEnabled = c === true)}
          />
          WebSocket-wrapped Shadowsocks
        </label>
        {#if v.websocketEnabled}
          <div class="space-y-1.5">
            <Label for={`${uid}-ws`}>WebSocket hostname</Label>
            <Input id={`${uid}-ws`} bind:value={v.websocketDomain} placeholder="ws.example.org" />
          </div>
        {/if}
      {/if}

      <AdvancedFold bind:open={advancedOpen} {changed} hint={W.advancedHint}>
        <div class="space-y-4 pt-2">
          <div class="space-y-1.5">
            <Label for={`${uid}-slug`}>Slug</Label>
            <Input
              id={`${uid}-slug`}
              value={slug}
              oninput={(e) => {
                slugTyped = true;
                v.slug = (e.currentTarget as HTMLInputElement).value;
              }}
              autocomplete="off"
              class="font-mono"
            />
            <p class="text-muted-foreground text-xs">
              Lowercase letters, digits and hyphens; used in links and the audit log.
            </p>
          </div>
          <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div class="space-y-1.5">
              <Label for={`${uid}-place`}>Place members see</Label>
              <Input
                id={`${uid}-place`}
                bind:value={v.locationLabel}
                placeholder="Kansas City, MO"
              />
            </div>
            <div class="space-y-1.5">
              <Label for={`${uid}-code`}>Location code</Label>
              <Input
                id={`${uid}-code`}
                bind:value={v.location}
                placeholder="MCI"
                autocomplete="off"
              />
            </div>
            <div class="space-y-1.5">
              <Label for={`${uid}-lat`}>Map latitude</Label>
              <Input
                id={`${uid}-lat`}
                bind:value={v.locationLat}
                placeholder="39.10"
                inputmode="decimal"
              />
            </div>
            <div class="space-y-1.5">
              <Label for={`${uid}-lng`}>Map longitude</Label>
              <Input
                id={`${uid}-lng`}
                bind:value={v.locationLng}
                placeholder="-94.58"
                inputmode="decimal"
              />
            </div>
            <div class="space-y-1.5">
              <Label for={`${uid}-prio`}>Priority</Label>
              <Input
                id={`${uid}-prio`}
                type="number"
                min={0}
                value={v.priority}
                oninput={(e) =>
                  (v.priority = Math.max(
                    0,
                    parseInt((e.currentTarget as HTMLInputElement).value, 10) || 0,
                  ))}
              />
            </div>
            <div class="space-y-1.5">
              <Label for={`${uid}-max`}>Most keys</Label>
              <Input
                id={`${uid}-max`}
                type="number"
                min={1}
                placeholder="No limit"
                bind:value={v.maxKeys}
              />
            </div>
          </div>
          <p class="text-muted-foreground text-xs">
            No place: members cannot pick it by location. No map position: no dot on the member map.
          </p>
          <fieldset class="space-y-2">
            <legend class="text-sm font-medium">Who can use it</legend>
            <label class="flex items-center gap-3 text-sm">
              <Checkbox
                checked={v.allowedTierIds.length === 0}
                onCheckedChange={(c) => {
                  if (c === true) v.allowedTierIds = [];
                }}
              />
              Every tier
            </label>
            {#each accessTiers as tier (tier.id)}
              <label class="flex items-center gap-3 text-sm">
                <Checkbox
                  checked={v.allowedTierIds.includes(tier.id)}
                  onCheckedChange={(c) =>
                    (v.allowedTierIds =
                      c === true
                        ? [...v.allowedTierIds, tier.id]
                        : v.allowedTierIds.filter((x) => x !== tier.id))}
                />
                Only {tier.name}
              </label>
            {/each}
          </fieldset>
          {#if v.backend === 'outline'}
            <div class="space-y-1.5">
              <Label for={`${uid}-prom`}>Prometheus URL</Label>
              <Input
                id={`${uid}-prom`}
                bind:value={v.prometheusUrl}
                placeholder="https://prom.example.org"
              />
            </div>
          {/if}
          <label class="flex items-center gap-3 text-sm">
            <Checkbox checked={v.isActive} onCheckedChange={(c) => (v.isActive = c === true)} />
            Give out new keys from it
          </label>
        </div>
      </AdvancedFold>
      {#if problem}<p class="text-destructive text-sm" role="alert">{problem}</p>{/if}
      <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
    </form>
  {:else if step === 'check'}
    <ol class="divide-y rounded-lg border" aria-live="polite">
      {#each lines as line (line.id)}
        {@const Icon = LINE_ICON[line.state]}
        <li class="flex items-start gap-3 px-3.5 py-3 text-sm" data-state={line.state}>
          <Icon class={cn('mt-0.5 size-4 shrink-0', LINE_LOOK[line.state])} aria-hidden="true" />
          <span class={cn('min-w-0 flex-1', line.state === 'todo' && 'text-muted-foreground')}>
            {line.label}
            {#if line.state === 'bad' && line.fact}
              <span class="text-destructive mt-0.5 block text-xs">{line.fact}</span>
            {/if}
          </span>
          {#if line.state !== 'bad' && line.fact}
            <span class="text-muted-foreground shrink-0 font-mono text-xs">{line.fact}</span>
          {/if}
        </li>
      {/each}
    </ol>
    {#if problem}<p class="text-destructive mt-3 text-sm" role="alert">{problem}</p>{/if}
  {:else if added && setupDone && setup.data}
    <ol class="divide-y rounded-lg border" data-slot="setup-done">
      <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
        <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span class="min-w-0 flex-1">
          {setup.data.adopted ? W.setupDone.adopted : W.setupDone.made}
        </span>
        {#if setup.data.profile}
          <span class="text-muted-foreground shrink-0 font-mono text-xs">
            {setup.data.profile.name}
          </span>
        {/if}
      </li>
      {#each setup.data.modes as m (m.slug)}
        <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
          <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <span class="min-w-0 flex-1">{m.name}</span>
          <span class="text-muted-foreground shrink-0 text-xs">{shapeWords(m.shape)}</span>
        </li>
      {/each}
    </ol>
    <p class="text-muted-foreground mt-3 text-sm">{W.setupDone.next}</p>
  {:else if added}
    <SetupForm
      bind:this={form}
      bind:ready={formReady}
      bind:busy={formBusy}
      slug={added.slug}
      setup={setup.data ?? null}
      {accounts}
      active={step === 'setup' && !!setup.data}
      actions={false}
    />
  {/if}
</StepDialog>
