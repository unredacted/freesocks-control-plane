<script lang="ts" module>
  import type { NodeTab } from '../lib/nodeSections';

  export interface ShellTab {
    id: NodeTab;
    label: string;
    count?: number | null;
    countTone?: 'muted' | 'warn' | 'bad';
  }
</script>

<script lang="ts">
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { cn } from '@client/lib/utils';
  import type { Snippet } from 'svelte';
  import Link from '@client/components/Link.svelte';
  import PageHeader from '../ui/PageHeader.svelte';
  import TabBar from '../ui/TabBar.svelte';
  import type { PillKind } from '../ui/parts';
  import type { AttentionItem } from '../../edges/lib/attention';
  import { useAcknowledgments } from '../lib/acknowledgments.svelte';
  import { edgeAlert } from '../lib/alerts';
  import Acknowledge from '../ui/Acknowledge.svelte';

  interface Props {
    title: string;
    flag?: string | null;
    status?: { kind: PillKind; label: string } | null;
    diagnosis?: { kind: PillKind; label: string; alert?: AttentionItem } | null;
    next?: { href: string; label: string } | null;
    verdict?: string | null;
    /**
     * The Overview's Action needed card lists at least one row: on Overview a
     * warning banner would only repeat it. Without rows the banner stays, as
     * it is then the only place the diagnosis is said.
     */
    overviewListsIssues?: boolean;
    back: { href: string; label: string; onclick?: (event: MouseEvent) => void };
    chips?: Snippet;
    meta?: Snippet;
    actions?: Snippet;
    tabs: readonly ShellTab[];
    current: NodeTab;
    hrefOf: (tab: NodeTab) => string;
    onPick: (tab: NodeTab) => void;
    children: Snippet;
  }
  let {
    title,
    flag = null,
    status = null,
    verdict = null,
    overviewListsIssues = false,
    diagnosis,
    next,
    back,
    chips,
    meta,
    actions,
    tabs,
    current,
    hrefOf,
    onPick,
    children,
  }: Props = $props();
  let expanded = $state(false);
  let trigger = $state<HTMLButtonElement>();
  const active = $derived(tabs.find((t) => t.id === current));
  const prefs = useAcknowledgments();
  const alert = $derived(diagnosis?.alert ? edgeAlert(diagnosis.alert) : null);
  function choose(tab: NodeTab) {
    if (expanded) trigger?.focus({ preventScroll: true });
    expanded = false;
    onPick(tab);
  }
</script>

<div class="mb-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
  <Link
    href={back.href}
    onclick={back.onclick}
    class="text-primary inline-flex min-h-11 items-center gap-1 text-[13px] font-semibold hover:underline"
  >
    <ChevronLeft class="size-3.5 rtl:rotate-180" aria-hidden="true" />
    {back.label}
  </Link>
  {#if actions}
    <div class="flex flex-wrap gap-2 text-[13px]">{@render actions()}</div>
  {/if}
</div>
<PageHeader
  class="mb-2 [overflow-wrap:anywhere] [&_h1]:text-2xl [&_h1]:tracking-tight [&_h1]:sm:text-[28px] max-sm:[&_[data-slot=page-meta]]:mt-0"
  {title}
  {flag}
  {status}
  {chips}
  {meta}
/>

<div class="mb-3 @container">
  <button
    type="button"
    bind:this={trigger}
    aria-expanded={expanded}
    aria-controls="node-navigation"
    onclick={() => (expanded = !expanded)}
    class="flex flex-wrap items-center gap-1.5 rounded-lg text-[13px] font-semibold @min-[580px]:hidden"
    aria-label="Other sections"
    aria-describedby="current-node-section"
  >
    <span
      id="current-node-section"
      class="bg-primary/10 text-primary inline-flex min-h-11 items-center rounded-lg px-3"
    >
      {active?.label}
      {active?.count ?? ''}
    </span>
    <span class="bg-muted flex min-h-11 items-center gap-1 rounded-lg px-3">
      Other sections <ChevronDown
        aria-hidden="true"
        class={cn('size-4', expanded && 'rotate-180')}
      />
    </span>
  </button>
  <div
    id="node-navigation"
    class={cn(
      'min-w-0 [&_nav]:mb-0 [&_ul]:min-w-0 [&_ul]:flex-wrap @max-[580px]:[&_ul]:grid @max-[580px]:[&_ul]:grid-cols-2 @max-[580px]:[&_a]:min-h-11',
      !expanded && '@max-[580px]:hidden',
    )}
  >
    <TabBar {tabs} {current} {hrefOf} onPick={choose} label="Node" testid="node-tabs" />
  </div>
</div>

<!-- On Overview a warning its Action needed card already lists is never said twice. -->
{#if verdict && diagnosis && (current === 'overview' ? !alert && !(overviewListsIssues && (diagnosis.kind === 'warn' || diagnosis.kind === 'bad')) : !alert || !prefs().has(alert))}
  <section
    class={cn(
      'mb-4 flex flex-wrap items-center justify-between gap-x-5 gap-y-2 rounded-xl border px-4 py-3 text-sm [overflow-wrap:anywhere]',
      diagnosis.kind === 'warn'
        ? 'border-warning/40 bg-warning-soft/55'
        : diagnosis.kind === 'bad'
          ? 'border-destructive/40 bg-destructive/5'
          : diagnosis.kind === 'ok'
            ? 'border-success/25 bg-success-soft/50'
            : 'bg-card',
    )}
    aria-label="Member availability"
  >
    <div role="status" class="min-w-0 flex-1 basis-80">
      <h2 class="font-display m-0 text-base font-bold">{diagnosis.label}</h2>
      <p class="m-0 mt-0.5">{verdict}</p>
    </div>
    {#if alert}<Acknowledge items={[alert]} compact />{/if}
    {#if next}
      <Link
        href={next.href}
        class={cn(
          'inline-flex min-h-11 items-center rounded-lg text-[13px] font-semibold',
          diagnosis.kind === 'warn' || diagnosis.kind === 'bad'
            ? 'bg-primary text-primary-foreground px-3 hover:bg-primary/90'
            : 'text-primary hover:underline',
        )}
      >
        {next.label}
      </Link>
    {/if}
  </section>
{/if}

<div id="node-tab-body" class="min-w-0" data-testid="node-tab-body">
  {@render children()}
</div>
