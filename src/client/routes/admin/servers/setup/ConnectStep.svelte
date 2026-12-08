<script lang="ts">
  /**
   * Set up FCP, step 1: Connect your backend. Add a backend's own fields and
   * requests (../components/BackendConnectFields.svelte,
   * ../lib/backendConnector.svelte.ts), laid out for a first run: the panel
   * address and API token, the name and slug (`remnawave-primary`, the node
   * role's default) under Advanced, "Other backend types" for Outline, and one
   * consent line, "Let FCP manage this backend", on by default: Connect then
   * turns on reading the backends and changes from here in one audited call.
   *
   * A panel that already has nodes is adopted: one sentence, then the slug
   * typed to confirm (the set-up run takes it over as it is).
   *
   * Props:
   *   existing: { slug, name, backend } | null   the backend already connected
   *   adopted: boolean                           the adoption was confirmed (URL)
   *   onConnected: ({ slug, backend, adopt }) => void
   *   footer: StepFooter                         (bindable, out)
   *   head: { heading, description }             (bindable, out)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { consentToManage, invalidateServers, serverTreeQuery } from '@client/lib/serversApi';
  import { invalidateSni } from '@client/lib/sniApi';
  import { cn } from '@client/lib/utils';
  import type { BackendId } from '../../../../../shared/contracts/backends';
  import BackendConnectFields from '../components/BackendConnectFields.svelte';
  import { ADD_BACKEND_WORDS, TYPE_WORDS } from '../lib/addBackendWords';
  import { BackendConnector } from '../lib/backendConnector.svelte';
  import {
    NEW_BACKEND,
    backendPayload,
    newBackendProblem,
    type BackendFormValues,
  } from '../lib/backendForm';
  import { codeOf } from '../lib/run';
  import { serverErrorWords } from '../lib/words';
  import { SETUP_BACKEND_SLUG } from './setupModel';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS as W } from './setupWords';

  interface Props {
    existing: { slug: string; name: string; backend: string } | null;
    adopted: boolean;
    onConnected: (r: { slug: string; backend: BackendId; adopt: boolean }) => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    existing,
    adopted,
    onConnected,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const connector = new BackendConnector(qc);

  let v = $state<BackendFormValues>({
    ...NEW_BACKEND,
    name: SETUP_BACKEND_SLUG,
    slug: SETUP_BACKEND_SLUG,
  });
  let advancedOpen = $state(false);
  let consent = $state(true);
  let busy = $state(false);
  let formProblem = $state<string | null>(null);
  const problem = $derived(formProblem ?? connector.problem);
  const values = (): BackendFormValues => ({ ...v });

  // The backend once connected (now, or before this tab was opened).
  const connected = $derived(
    connector.saved ? { ...connector.saved, backend: v.backend as string } : existing,
  );
  const tree = serverTreeQuery(() =>
    connected && connected.backend === 'remnawave' ? connected.slug : null,
  );
  const nodesOnPanel = $derived(
    connector.read.phase === 'done' ? connector.read.nodes : (tree.data?.nodes.length ?? null),
  );
  // A panel with nodes is adopted, once confirmed by typing its slug.
  const mustAdopt = $derived(!!connected && !adopted && (nodesOnPanel ?? 0) > 0);
  let typed = $state('');

  // Anything typed in the connection fields: the last test no longer holds.
  $effect(() => {
    void v.backend;
    void v.baseUrl;
    void v.apiToken;
    void v.apiUrl;
    connector.untest();
  });

  async function test() {
    formProblem = null;
    await connector.runTest(values());
  }

  async function connect() {
    formProblem = newBackendProblem(values());
    if (formProblem) return;
    try {
      backendPayload(values());
    } catch (e) {
      formProblem = (e as Error).message;
      advancedOpen = true;
      return;
    }
    if (connector.added === 'failed') connector.added = 'no';
    busy = true;
    try {
      if (connector.test.phase !== 'ok' && !(await connector.runTest(values()))) return;
      const saved = await connector.add(values());
      if (!saved) return;
      if (consent && v.backend === 'remnawave') {
        try {
          await consentToManage(saved.slug);
        } catch (e) {
          toast.error(serverErrorWords(codeOf(e)));
        } finally {
          invalidateServers(qc);
          invalidateSni(qc);
        }
      }
      const nodes = connector.read.phase === 'done' ? connector.read.nodes : 0;
      if (v.backend !== 'remnawave' || nodes === 0)
        onConnected({ slug: saved.slug, backend: v.backend, adopt: false });
    } finally {
      busy = false;
    }
  }

  const switchType = () => {
    v.backend = v.backend === 'remnawave' ? 'outline' : 'remnawave';
    formProblem = null;
  };

  $effect(() => {
    if (connected && mustAdopt) {
      head = { heading: W.adopt.heading, description: W.adopt.description };
      footer = {
        ...EMPTY_FOOTER,
        primary: {
          label: W.adopt.action,
          run: () => onConnected({ slug: connected.slug, backend: 'remnawave', adopt: true }),
          disabled: typed.trim() !== connected.slug,
        },
      };
    } else if (connected) {
      head = { heading: W.connected.heading, description: W.connected.description };
      footer = {
        ...EMPTY_FOOTER,
        primary: {
          label: 'Continue',
          run: () =>
            onConnected({
              slug: connected.slug,
              backend: connected.backend as BackendId,
              adopt: adopted,
            }),
        },
      };
    } else {
      head = {
        heading: ADD_BACKEND_WORDS.connect[v.backend].heading,
        description: ADD_BACKEND_WORDS.connect[v.backend].description,
      };
      footer = {
        primary: { label: W.connect.action, run: () => void connect(), busy },
        extras: [
          {
            label: W.connect.test,
            variant: 'outline',
            run: () => void test(),
            disabled: busy,
            busy: connector.test.phase === 'running' && !busy,
          },
        ],
        back: {
          label: v.backend === 'remnawave' ? W.connect.otherTypes : TYPE_WORDS.remnawave,
          run: switchType,
          disabled: busy,
        },
        note: null,
      };
    }
  });
</script>

{#if connected && mustAdopt}
  <div class="space-y-4">
    <p class="text-sm">
      {W.adopt.line(nodesOnPanel ?? 0)}
    </p>
    <div class="space-y-1.5">
      <Label for={`${uid}-typed`}>Type {connected.slug} to adopt it</Label>
      <Input
        id={`${uid}-typed`}
        bind:value={typed}
        autocomplete="off"
        spellcheck={false}
        class="font-mono"
      />
    </div>
  </div>
{:else if connected}
  <ol class="divide-y rounded-lg border" data-slot="connected">
    <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
      <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <span class="min-w-0 flex-1">{W.connected.line(connected.name)}</span>
      <span class="text-muted-foreground shrink-0 text-xs">
        {TYPE_WORDS[connected.backend as BackendId] ?? connected.backend}
      </span>
    </li>
    {#if connected.backend === 'remnawave'}
      <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
        <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span class="min-w-0 flex-1">{W.connected.nodes(nodesOnPanel)}</span>
      </li>
    {/if}
  </ol>
{:else}
  <form
    class="space-y-4"
    onsubmit={(e) => {
      e.preventDefault();
      void connect();
    }}
  >
    <BackendConnectFields
      bind:values={v}
      slug={v.slug}
      onSlug={(typed) => (v.slug = typed)}
      nameIn="advanced"
      bind:advancedOpen
      advancedHint={W.connect.advancedHint}
    />
    {#if connector.test.phase !== 'idle'}
      <p
        class={cn(
          'flex items-start gap-2 text-sm',
          connector.test.phase === 'failed' && 'text-destructive',
        )}
        role="status"
        aria-live="polite"
      >
        {#if connector.test.phase === 'running'}
          <LoaderCircle class="text-info mt-0.5 size-4 shrink-0 animate-spin" aria-hidden="true" />
          {W.connect.testing}
        {:else if connector.test.phase === 'ok'}
          <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
          {W.connect.reached}
        {:else if connector.test.phase === 'failed'}
          <CircleX class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          {connector.test.error}
        {/if}
      </p>
    {/if}
    {#if v.backend === 'remnawave'}
      <label
        class={cn(
          'grid cursor-pointer grid-cols-[18px_minmax(0,1fr)] items-start gap-2.5 rounded-[10px] border p-3',
          consent ? 'border-primary bg-primary/5' : 'bg-card',
        )}
      >
        <input
          type="checkbox"
          class="accent-primary mt-0.5 size-4"
          bind:checked={consent}
          data-slot="manage-consent"
        />
        <span class="min-w-0">
          <b class="block text-[13.5px] font-semibold">{W.consent.title}</b>
          <small class="text-muted-foreground block text-xs">{W.consent.line}</small>
        </span>
      </label>
    {/if}
    {#if problem}<p class="text-destructive text-sm" role="alert">{problem}</p>{/if}
    <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
  </form>
{/if}
