<script lang="ts" module>
  import type { ServerSummary } from '@shared/contracts/servers';

  /** Only URL-safe step data. Never retain a command, address or token on close. */
  export interface PausedEnrollment {
    step: 'run' | 'online';
    server: string;
    mode: string;
    name: string;
  }

  export interface NodeEntry {
    instances: ServerSummary['instances'];
    loading: boolean;
    failed: boolean;
    manageOn: boolean;
    observeOn: boolean;
    resume: PausedEnrollment | null;
    onOrigin: () => void;
    onRetry: () => void;
  }
</script>

<script lang="ts">
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import * as Dialog from '@client/components/ui/dialog';
  import { Button } from '@client/components/ui/button';
  import { setSearchParams } from '@client/lib/urlState.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import { serversPaths } from '../lib/routes';
  import type { AddNodeBackend } from './AddNodeDialog.svelte';

  let {
    entry,
    backends,
    selected,
    onAdopt,
    onByHand,
    onClose,
  }: {
    entry: NodeEntry;
    backends: AddNodeBackend[];
    selected: string;
    onAdopt: (slug: string) => void;
    onByHand: (slug: string) => void;
    onClose: () => void;
  } = $props();

  const loading = $derived(!backends.length && entry.loading);
  let title = $state<HTMLElement | null>(null);
  const hasMode = (b: AddNodeBackend) => b.modes.some((m) => m.placement === 'bound');
  const slug = $derived(
    selected || backends.find(hasMode)?.slug || backends[0]?.slug || entry.instances[0]?.slug || '',
  );
  const instance = $derived(entry.instances.find((i) => i.slug === slug));
  const backend = $derived(backends.find((b) => b.slug === slug));
  const fresh = $derived(backend && hasMode(backend));
  const adopt = $derived(backend?.adoptable && backend.modes.length);
  const paused = $derived(entry.resume?.server === slug ? entry.resume : null);
  const recovery = $derived.by(() => {
    if (fresh) return null;
    const settings = serversPaths.backends({ backend: instance?.slug });
    if (entry.failed && !backend)
      return {
        text: 'Backend details could not be loaded.',
        label: 'Check backends',
        href: settings,
      };
    if (!entry.instances.length)
      return {
        text: 'Installing or adopting a node requires a backend.',
        label: 'Connect a backend',
        href: serversPaths.setup('connect'),
      };
    if (!instance)
      return {
        text: 'The selected backend is unavailable. Choose another backend or check its settings.',
        label: 'Check backends',
        href: settings,
      };
    if (!instance.isActive || !instance.writable || !instance.observable)
      return {
        text: !instance.isActive
          ? 'This backend is switched off.'
          : 'This backend does not allow node changes.',
        label: 'Review backend settings',
        href: settings,
      };
    if (!entry.manageOn)
      return {
        text: 'Backend changes are off. Enable changes to install or adopt a node.',
        label: 'Review backend permissions',
        href: edgesPaths.settings({ field: 'manage.enabled' }),
      };
    if (backend && backend.modes.length)
      return {
        text: 'A new machine needs a connection mode in a pool on this backend.',
        label: 'Set up mode pools',
        href: serversPaths.pools(),
      };
    if (!entry.observeOn && instance.setUp && !backend)
      return {
        text: 'Backend reading is off.',
        label: 'Review backend reading',
        href: edgesPaths.settings({ field: 'manage.observe' }),
      };
    return {
      text: 'Finish backend setup and choose a connection mode to install or adopt a node.',
      label: 'Continue setup',
      href: serversPaths.setup() + '?backend=' + encodeURIComponent(slug),
    };
  });
</script>

{#snippet option(label: string, hint: string, action: () => void)}
  <button
    type="button"
    onclick={action}
    class="hover:bg-primary/5 focus-visible:ring-ring flex min-h-[76px] w-full items-center justify-between gap-3 px-4 py-3 text-start outline-none focus-visible:ring-2 focus-visible:ring-inset"
  >
    <span class="min-w-0">
      <b class="block text-[15px]">{label}</b>
      <span class="text-muted-foreground mt-0.5 block text-[13.5px]">{hint}</span>
    </span>
    <ChevronRight aria-hidden="true" class="text-muted-foreground size-4 shrink-0" />
  </button>
{/snippet}

<Dialog.Root
  open
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  <Dialog.Content
    showCloseButton={false}
    onOpenAutoFocus={(e) => {
      e.preventDefault();
      title?.focus();
    }}
    class="bg-background max-h-[calc(100dvh-2rem)] grid-cols-1 gap-3 overflow-y-auto wrap-anywhere sm:max-w-[668px] sm:p-6 max-sm:inset-0 max-sm:h-dvh max-sm:max-h-none max-sm:max-w-none max-sm:translate-none max-sm:content-start max-sm:rounded-none"
  >
    <div class="flex items-center justify-between font-bold">
      Node setup
      <Button variant="link" class="min-h-11 px-0 sm:min-h-8" onclick={onClose}>Close</Button>
    </div>
    <div>
      <Dialog.Title
        bind:ref={title}
        tabindex={-1}
        class="font-display text-2xl leading-tight font-bold outline-none"
      >
        What are you adding?
      </Dialog.Title>
      <Dialog.Description class="mt-1">
        {loading
          ? 'Checking backends…'
          : entry.instances.length > 1 || (slug && !instance)
            ? 'Choose a backend for installation or adoption.'
            : instance
              ? 'Backend ' + instance.name
              : 'Manual origins work without a backend.'}
      </Dialog.Description>
    </div>
    {#if !loading && (entry.instances.length > 1 || (slug && !instance && entry.instances.length))}
      <select
        aria-label="Backend"
        class="bg-background border-input min-h-11 w-full rounded-md border px-3 text-sm sm:min-h-9"
        value={slug}
        onchange={(e) =>
          setSearchParams({ server: e.currentTarget.value, mode: null, name: null, step: null })}
      >
        {#if !instance}<option value={slug} disabled>{slug} (unavailable)</option>{/if}
        {#each entry.instances as i (i.slug)}
          <option value={i.slug}>{i.name}</option>
        {/each}
      </select>
    {/if}
    {#if !loading && paused && backend}
      <button
        class="text-primary bg-primary/5 rounded-xl border p-3 text-start hover:underline"
        onclick={() => setSearchParams({ ...paused })}
      >
        <b class="block">Resume {paused.name}</b>
        {paused.step === 'run' ? 'Installation' : 'Activation'} · {backend.name} · {backend.modes.find(
          (m) => m.slug === paused.mode,
        )?.name ?? paused.mode}
      </button>
    {/if}
    <div class="bg-popover divide-y overflow-hidden rounded-xl border">
      {#if !loading && fresh}
        {@render option('A new machine', 'Install a node on a fresh Debian server.', () =>
          setSearchParams({ step: 'serves', server: slug, mode: null, name: null }),
        )}
      {/if}
      {#if !loading && adopt}
        {@render option(
          'An existing backend node',
          'Manage a running node without installing software.',
          () => onAdopt(slug),
        )}
      {/if}
      {@render option(
        'An address I manage myself',
        'Create a manual origin. You distribute the client settings.',
        entry.onOrigin,
      )}
    </div>
    {#if !loading}
      {#if recovery}
        <div role="status" class="bg-muted/50 space-y-1 rounded-xl border p-3">
          <p>{recovery.text}</p>
          <a
            class="text-primary inline-flex min-h-11 items-center gap-1 font-semibold hover:underline"
            href={recovery.href}
            target="_blank"
            rel="noopener noreferrer"
          >
            {recovery.label}<ExternalLink class="size-3.5" aria-hidden="true" /><span
              class="sr-only"
            >
              (opens in a new tab)
            </span>
          </a>
          <div
            class="text-muted-foreground flex flex-wrap items-center justify-between gap-2 text-xs"
          >
            Return to this tab after making changes.
            <Button variant="outline" class="max-sm:min-h-11" onclick={entry.onRetry}>
              Check again
            </Button>
          </div>
        </div>
      {:else}
        <div class="bg-muted/50 rounded-xl border p-3">
          <h3 class="font-display text-base font-bold">New machine requirements</h3>
          <p class="mt-1">
            Use Debian 12 or 13 with a public address. You’ll choose a connection mode and review
            the installation before anything runs.
          </p>
        </div>
      {/if}
      {#if backend}
        <p class="text-muted-foreground text-[13px]">
          {adopt
            ? 'Already configured but missing from the backend?'
            : 'No existing nodes are available to adopt here.'}
          <button
            class="text-primary min-h-11 font-semibold hover:underline sm:min-h-8"
            onclick={() => onByHand(slug)}
          >
            Add a backend record
          </button>
        </p>
      {/if}
    {/if}
  </Dialog.Content>
</Dialog.Root>
