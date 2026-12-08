<script lang="ts">
  /**
   * One problem in an Action needed list: a tile with the severity's glyph and
   * colour, the title (with a count when it stands for several, and who it is
   * about), ONE fact under it, how long it has lasted, and a chevron. It opens
   * in place into `body`: why it matters and its buttons. A row may also carry
   * one button that shows while it is closed (`action`), or lead elsewhere
   * (`href`: the whole row is a link, with a › instead of the chevron).
   *
   * Rows stack with a hairline between them; put them in a Card, or in a
   * `<ul class="divide-y">` (`flush` drops the row's own top hairline there).
   *
   * Props:
   *   severity: ProblemSeverity | null   'critical' | 'warning' | 'info' | 'ok'; null: no tile
   *   title: string
   *   subject?: string | null    who or what it is about (muted, after the title)
   *   count?: number             items behind a grouped row (shown from 2)
   *   fact?: string | null       one short line under the title
   *   since?: string | number | null   when it started: "for 41 min"
   *   now?: number               the clock for `since` (tests; default Date.now())
   *   body?: Snippet             what opens: why, then the buttons; no chevron without it
   *   action?: Snippet           a button shown on the closed row
   *   href?: string              the row is a link instead
   *   open?: boolean             (bindable) the body is shown
   *   nested?: boolean           a row inside another row's body: no tile, tighter
   *   flush?: boolean            no top hairline (inside a divide-y list)
   */
  import type { Snippet } from 'svelte';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import CountBadge from './CountBadge.svelte';
  import { PROBLEM_GLYPH, problemAge, type ProblemSeverity } from './parts';

  interface Props {
    severity: ProblemSeverity | null;
    title: string;
    subject?: string | null;
    count?: number;
    fact?: string | null;
    since?: string | number | null;
    now?: number;
    body?: Snippet;
    action?: Snippet;
    href?: string;
    open?: boolean;
    nested?: boolean;
    flush?: boolean;
  }
  let {
    severity,
    title,
    subject = null,
    count,
    fact = null,
    since = null,
    now,
    body,
    action,
    href,
    open = $bindable(false),
    nested = false,
    flush = false,
  }: Props = $props();

  const uid = $props.id();
  const TILE: Record<ProblemSeverity, string> = {
    critical: 'bg-destructive/15 text-destructive',
    warning: 'bg-warning-soft text-warning',
    info: 'bg-info-soft text-info',
    ok: 'bg-success-soft text-success',
  };
  const WORD: Record<ProblemSeverity, string> = {
    critical: 'Critical',
    warning: 'Warning',
    info: 'Info',
    ok: 'Solved',
  };
  const age = $derived(problemAge(since, now ?? Date.now()));
  const tile = $derived(!nested && severity !== null);
  const toggles = $derived(!!body && !href);
  const columns = $derived(
    [
      tile ? '30px' : null,
      'minmax(0,1fr)',
      age ? 'auto' : null,
      action ? 'auto' : null,
      toggles || href ? '28px' : null,
    ]
      .filter(Boolean)
      .join(' '),
  );
  const toggle = () => (open = !open);
</script>

{#snippet text()}
  <span class="block min-w-0">
    <span class="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
      <b class="text-foreground text-sm font-semibold">{title}</b>
      {#if count !== undefined && count > 1}<CountBadge {count} />{/if}
      {#if subject}
        <span
          class="text-muted-foreground min-w-0 truncate font-mono text-[12.5px]"
          title={subject}
        >
          {subject}
        </span>
      {/if}
    </span>
    {#if fact}<span class="text-muted-foreground mt-0.5 block text-[12.5px]">{fact}</span>{/if}
    {#if age}<span class="text-muted-foreground/80 mt-0.5 block text-xs sm:hidden">{age}</span>{/if}
  </span>
{/snippet}

{#snippet cells()}
  {#if tile && severity}
    <span
      class={cn('grid size-[30px] place-items-center rounded-lg text-sm font-bold', TILE[severity])}
      aria-hidden="true"
    >
      {PROBLEM_GLYPH[severity]}
    </span>
  {/if}
  {#if severity && !nested}<span class="sr-only">{WORD[severity]}:</span>{/if}
  {#if toggles}
    <!-- The text opens the row too, for a mouse; the chevron is the control. -->
    <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
    <div class="min-w-0 cursor-pointer" onclick={toggle}>{@render text()}</div>
  {:else}
    {@render text()}
  {/if}
  {#if age}
    <time
      class="text-muted-foreground/80 hidden font-mono text-xs whitespace-nowrap sm:block"
      datetime={new Date(since!).toISOString()}
      title={new Date(since!).toLocaleString()}
    >
      {age}
    </time>
  {/if}
  {#if action}
    <!-- In a row narrower than 512px the button drops under the text, so the title keeps its width. -->
    <div
      class={cn(
        '-my-0.5 shrink-0 @max-lg:order-last @max-lg:col-span-full @max-lg:my-0',
        tile && '@max-lg:ps-[42px]',
      )}
    >
      {@render action()}
    </div>
  {/if}
{/snippet}

<div
  data-slot="problem-row"
  data-open={toggles ? open : undefined}
  class={cn('@container', !flush && 'border-border/70 border-t', toggles && open && 'bg-accent/60')}
>
  {#if href}
    <Link
      {href}
      class="hover:bg-accent/60 focus-visible:ring-ring/50 grid items-center gap-3 px-4 py-[11px] outline-none focus-visible:ring-3 focus-visible:ring-inset sm:px-[18px]"
      style={`grid-template-columns:${columns}`}
    >
      {@render cells()}
      <ChevronRight
        class="text-muted-foreground/80 size-4 justify-self-center [grid-column:-2/-1] rtl:rotate-180"
        aria-hidden="true"
      />
    </Link>
  {:else}
    <div
      class={cn('grid items-center gap-3 py-[11px]', nested ? 'px-3' : 'px-4 sm:px-[18px]')}
      style:grid-template-columns={columns}
    >
      {@render cells()}
      {#if toggles}
        <button
          type="button"
          class="text-muted-foreground/80 hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 inline-flex size-7 items-center justify-center rounded-md outline-none [grid-column:-2/-1] focus-visible:ring-3"
          aria-expanded={open}
          aria-controls={`${uid}-body`}
          aria-label={`${open ? 'Hide' : 'Show'} details: ${title}`}
          onclick={toggle}
        >
          <ChevronDown
            class={cn('size-4 transition-transform', open && 'rotate-180')}
            aria-hidden="true"
          />
        </button>
      {/if}
    </div>
  {/if}
  {#if toggles && open}
    <div
      id={`${uid}-body`}
      data-slot="problem-body"
      class={cn(
        'text-body space-y-2.5 pb-3.5 text-[13.5px] [&_p]:m-0',
        nested ? 'px-3' : tile ? 'ps-4 pe-4 sm:ps-[60px] sm:pe-[18px]' : 'px-4 sm:px-[18px]',
      )}
    >
      {@render body!()}
    </div>
  {/if}
</div>
