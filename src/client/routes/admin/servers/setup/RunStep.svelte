<script lang="ts">
  /**
   * Set up FCP, step 3: Set it up. Runs the backend set-up (convex/backendSetup.ts,
   * the same request as a backend's Set up on Nodes) with the modes step 2
   * picked, then follows it line by line in plain words (setupModel.ts
   * `runLines`). Closing the tab never stops it; reopened, the step shows the
   * run where it is. While changes from here are off, one line turns them on.
   *
   * Props:
   *   slug: string                 the backend
   *   modes: ModeSetupInput[]      what to set up (setupModel.ts `setupModesFor`)
   *   originDns                    the zone for WebSocket node hostnames, or null (`originDnsFor`)
   *   adopt: boolean               the panel's nodes are taken over (confirmed in step 1)
   *   onNext: () => void
   *   footer, head                 (bindable, out)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import Circle from '@lucide/svelte/icons/circle';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import {
    invalidateServers,
    serverKeys,
    serverSummaryQuery,
    setupQuery,
    startSetup,
  } from '@client/lib/serversApi';
  import { cn } from '@client/lib/utils';
  import type { ModeSetupInput } from '../../../../../shared/contracts/servers';
  import ChangesConsent from '../components/ChangesConsent.svelte';
  import { codeOf } from '../lib/run';
  import { serverErrorWords } from '../lib/words';
  import { runLines } from './setupModel';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  interface Props {
    slug: string;
    modes: ModeSetupInput[];
    originDns: { accountId: string; zoneId: string } | null;
    adopt: boolean;
    onNext: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    slug,
    modes,
    originDns,
    adopt,
    onNext,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const W = SETUP_WORDS.setup;
  const qc = useQueryClient();
  const summary = serverSummaryQuery();
  const manageOn = $derived(summary.data?.config['manage.enabled'] ?? false);
  const setup = setupQuery(() => slug);
  const view = $derived(setup.data ?? null);
  const ready = $derived(!!view?.exists && view.state === 'ready' && !view.running);
  const stopped = $derived(!!view?.exists && !view.running && view.state !== 'ready');
  let sending = $state(false);
  let refused = $state<string | null>(null);
  const lines = $derived(runLines(view));

  async function start() {
    sending = true;
    refused = null;
    try {
      await startSetup(slug, {
        profileName: 'FreeSocks-Config',
        modes,
        originDns,
        adopt,
      });
    } catch (e) {
      refused = serverErrorWords(codeOf(e));
    } finally {
      sending = false;
      invalidateServers(qc);
      void qc.invalidateQueries({ queryKey: serverKeys.setup(slug) });
    }
  }

  $effect(() => {
    head = { heading: W.heading, description: W.description };
    footer = ready
      ? { ...EMPTY_FOOTER, primary: { label: 'Continue', run: onNext } }
      : {
          ...EMPTY_FOOTER,
          primary: {
            label: view?.running || sending ? W.running : stopped ? W.again : W.start,
            run: () => void start(),
            busy: sending || !!view?.running,
            disabled: !manageOn || modes.length === 0,
          },
        };
  });

  const ICON = { done: CircleCheck, bad: CircleX, running: LoaderCircle, todo: Circle } as const;
  const LOOK = {
    done: 'text-success',
    bad: 'text-destructive',
    running: 'text-info animate-spin',
    todo: 'text-muted-foreground/60',
  } as const;
</script>

<div class="space-y-4">
  <ChangesConsent />
  <ol class="divide-y rounded-lg border" aria-live="polite" data-slot="setup-run">
    {#each lines as line (line.id)}
      {@const Icon = ICON[line.state]}
      <li class="flex items-start gap-3 px-3.5 py-2.5 text-sm" data-state={line.state}>
        <Icon class={cn('mt-0.5 size-4 shrink-0', LOOK[line.state])} aria-hidden="true" />
        <span class={cn('min-w-0 flex-1', line.state === 'todo' && 'text-muted-foreground')}>
          {line.label}
        </span>
      </li>
    {/each}
  </ol>
  {#if ready}
    <p class="text-success text-sm" role="status">{W.done}</p>
  {:else if stopped && view}
    <p class="text-destructive text-sm" role="alert">{serverErrorWords(view.code)}</p>
  {:else if refused}
    <p class="text-destructive text-sm" role="alert">{refused}</p>
  {/if}
</div>
