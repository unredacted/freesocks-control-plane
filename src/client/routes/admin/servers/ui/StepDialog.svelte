<script lang="ts" module>
  export interface StepDialogMode {
    /** What the toggle chooses, for a screen reader ("How to run it"). */
    label: string;
    options: ReadonlyArray<{ id: string; label: string }>;
    value: string;
    onChange: (id: string) => void;
  }
</script>

<script lang="ts">
  /**
   * A guided flow, one step at a time (Add a node, Front a node, Set up FCP):
   * a rail on the left with the flow's name, an optional two-way toggle ("On
   * the machine" / "With Ansible"), every step (a done step keeps a short
   * summary of what was chosen) and a note at its foot; the current step on
   * the right; a footer with Back on the left and the primary button on the
   * right. On a phone it opens as a full-height sheet, the rail shrunk to a row
   * of dots.
   *
   * Closing it never stops anything: a run the flow started keeps going
   * (`running` puts that on the rail), and the page that opened it shows the
   * same progress.
   *
   * Props:
   *   open: boolean                       (bindable)
   *   title: string                       the flow ("New node"), on the rail
   *   steps: StepDialogStep[]             { id, title, note?, summary? } in order (parts.ts)
   *   current: string                     the step shown (one no step has: the page after them, "Done")
   *   done?: string[]                     steps already done out of order (see stepStates)
   *   onStep?: (id: string) => void       go back to a done step from the rail; no links without it
   *   mode?: StepDialogMode               the segmented toggle at the top of the rail
   *   heading?: string                    the step's heading (default: the step's title)
   *   description?: string | null         one sentence under the heading
   *   running?: boolean                   work is under way: the rail says closing keeps it going
   *   railNote?: string | null            the rail's note otherwise ("Nothing changes until ...")
   *   onBack?: () => void                 the Back button, left (none without it)
   *   backLabel?: string                  default "Back"
   *   onContinue?: () => void             the primary button, right (none without it)
   *   continueLabel?: string              default "Continue"
   *   continueDisabled?: boolean
   *   continueBusy?: boolean              the primary button shows it is working
   *   footerNote?: Snippet                muted words before the buttons ("Waiting for the node…")
   *   footerActions?: Snippet             more buttons, before the primary one ("Open the node")
   *   children: Snippet                   the current step's body
   *   onOpenChange?: (open: boolean) => void
   *   page?: boolean                      the dialog is the whole page (Set up FCP): it fills the
   *                                       window, the step held to a readable width
   */
  import type { Snippet } from 'svelte';
  import { MediaQuery } from 'svelte/reactivity';
  import { Dialog as DialogPrimitive } from 'bits-ui';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import X from '@lucide/svelte/icons/x';
  import { t } from '@client/lib/i18n/index.svelte';
  import Info from '@lucide/svelte/icons/info';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import * as Sheet from '@client/components/ui/sheet';
  import { cn } from '@client/lib/utils';
  import { DIALOG_FIT } from '../../edges/lib/dialogLayout';
  import { stepStates, type StepDialogStep } from './parts';

  interface Props {
    open: boolean;
    title: string;
    steps: StepDialogStep[];
    current: string;
    done?: string[];
    onStep?: (id: string) => void;
    mode?: StepDialogMode;
    heading?: string;
    description?: string | null;
    running?: boolean;
    railNote?: string | null;
    onBack?: () => void;
    backLabel?: string;
    onContinue?: () => void;
    continueLabel?: string;
    continueDisabled?: boolean;
    continueBusy?: boolean;
    footerNote?: Snippet;
    footerActions?: Snippet;
    children: Snippet;
    onOpenChange?: (open: boolean) => void;
    page?: boolean;
    /** Backend onboarding has an in-step review as well as separate steps. */
    onboarding?: boolean;
  }
  let {
    open = $bindable(false),
    title,
    steps,
    current,
    done = [],
    onStep,
    mode,
    heading,
    description = null,
    running = false,
    railNote = null,
    onBack,
    backLabel = 'Back',
    onContinue,
    continueLabel = 'Continue',
    continueDisabled = false,
    continueBusy = false,
    footerNote,
    footerActions,
    children,
    onOpenChange,
    page = false,
    onboarding = false,
  }: Props = $props();
  // The whole page: the step and its buttons keep a readable width in a wide window.
  const pageWidth = $derived(page ? 'mx-auto w-full max-w-[620px]' : '');
  let expanded = $state(false);

  const onboardingStyle = $derived(
    (onboarding || page) &&
      'wrap-anywhere max-sm:[&_button:not([role=switch],[role=checkbox])]:min-h-11 max-sm:[&_input:not([type=checkbox],[type=radio])]:min-h-11 max-sm:[&_select]:min-h-11',
  );
  const phone = new MediaQuery('max-width: 639.98px');
  const states = $derived(stepStates(steps, current, done));
  const index = $derived(
    Math.max(
      0,
      steps.findIndex((s) => s.id === current),
    ),
  );
  const step = $derived(steps[index]);
  // `current` names no step: the page after them (every step done).
  const afterSteps = $derived(!steps.some((s) => s.id === current));
  const note = $derived(
    running ? 'Closing this keeps it going. The page shows the same steps.' : railNote,
  );

  // Opening (or moving to another step) reads the step's heading first, not the rail's first link.
  let headingEl = $state<HTMLElement | null>(null);
  // Review and edit share a rail position. Reset scroll and announce the new
  // heading on both transitions, including a review opened from the footer.
  $effect(() => {
    if (!open || (!onboarding && !page) || !heading || !headingEl) return;
    void current;
    if (headingEl.closest('[data-slot=step-dialog]')?.querySelector('input[type=radio]:focus'))
      return;
    expanded = false;
    headingEl.focus({ preventScroll: true });
    headingEl.closest('[data-step-body]')?.scrollTo?.(0, 0);
  });
  const focusHeading = (e: Event) => {
    e.preventDefault();
    headingEl?.focus();
  };
</script>

{#snippet toggle(extra: string)}
  {#if mode}
    <div
      role="radiogroup"
      aria-label={mode.label}
      data-slot="step-mode"
      class={cn('grid rounded-lg border p-0.5 text-xs', extra)}
      style:grid-template-columns={`repeat(${mode.options.length}, minmax(0, 1fr))`}
    >
      {#each mode.options as o (o.id)}
        <button
          type="button"
          role="radio"
          aria-checked={o.id === mode.value}
          class={cn(
            'focus-visible:ring-ring/50 rounded-md px-1 py-1 text-center outline-none focus-visible:ring-3',
            o.id === mode.value
              ? 'bg-muted text-foreground font-semibold'
              : 'text-muted-foreground hover:text-foreground',
          )}
          onclick={() => mode.onChange(o.id)}
        >
          {o.label}
        </button>
      {/each}
    </div>
  {/if}
{/snippet}

{#snippet rail()}
  <nav
    aria-label={`${title} steps`}
    class={cn(
      'bg-card flex min-h-0 flex-col overflow-y-auto px-4 py-[18px]',
      page ? 'mt-2 max-h-[45dvh] rounded-xl border' : 'border-e max-sm:hidden',
    )}
    data-slot="step-rail"
  >
    {#if !page}<p class="font-display mb-3 text-[15px] font-bold">{title}</p>{/if}
    {@render toggle('mb-4')}
    <ol class="flex flex-col">
      {#each steps as s, i (s.id)}
        {@const state = states[s.id]}
        {@const canGo = !!onStep && state === 'done'}
        {@const last = i === steps.length - 1}
        <li class="relative">
          {#if !last}
            <!-- The line down to the next step. -->
            <span
              class="bg-border absolute start-[12.5px] top-[32px] -bottom-1.5 w-px"
              aria-hidden="true"
            ></span>
          {/if}
          {#snippet stepInner()}
            <span
              class={cn(
                'bg-card relative z-[1] grid size-[26px] place-items-center rounded-full border-[1.5px] text-xs',
                state === 'done' && 'border-primary text-primary',
                state === 'current' && 'border-foreground text-foreground font-bold',
                state === 'upcoming' && 'text-muted-foreground',
              )}
              aria-hidden="true"
            >
              {state === 'done' ? '✓' : i + 1}
            </span>
            <span class="min-w-0">
              <b
                class={cn(
                  'mt-[3px] block text-[13.5px]',
                  state === 'upcoming' ? 'text-muted-foreground font-medium' : 'font-semibold',
                  canGo && 'group-hover:underline',
                )}
              >
                {s.title}
              </b>
              {#if state === 'done'}<span class="sr-only"> (done)</span>{/if}
              {#if state === 'done' && s.summary}
                <small
                  class="text-muted-foreground block [overflow-wrap:anywhere] font-mono text-[11.5px]"
                  data-slot="step-summary"
                >
                  {s.summary}
                </small>
              {:else if s.note}
                <small class="text-muted-foreground block text-[11.5px]">{s.note}</small>
              {/if}
            </span>
          {/snippet}
          {#if canGo}
            <button
              type="button"
              onclick={() => onStep?.(s.id)}
              data-state={state}
              class={cn(
                'grid w-full grid-cols-[26px_minmax(0,1fr)] gap-2.5 rounded-md py-1.5 text-start',
                canGo && 'group focus-visible:ring-ring/50 outline-none focus-visible:ring-3',
              )}
            >
              {@render stepInner()}
            </button>
          {:else}
            <div
              aria-current={state === 'current' ? 'step' : undefined}
              data-state={state}
              class={cn(
                'grid w-full grid-cols-[26px_minmax(0,1fr)] gap-2.5 rounded-md py-1.5 text-start',
                canGo && 'group focus-visible:ring-ring/50 outline-none focus-visible:ring-3',
              )}
            >
              {@render stepInner()}
            </div>
          {/if}
        </li>
      {/each}
    </ol>
    {#if note && !page}
      <p
        class="text-muted-foreground mt-auto flex gap-1.5 pt-5 text-[11.5px]"
        data-slot="step-note"
      >
        <Info class="mt-px size-3.5 shrink-0" aria-hidden="true" />
        <span>{note}</span>
      </p>
    {/if}
  </nav>
{/snippet}

{#snippet dots()}
  <!-- The phone's rail: one dot per step, the current one wide. -->
  <ol class="flex items-center gap-1.5 sm:hidden" aria-hidden="true">
    {#each steps as s (s.id)}
      <li
        class={cn(
          'h-1.5 rounded-full',
          states[s.id] === 'current' ? 'bg-primary w-5' : 'w-1.5',
          states[s.id] === 'done' && 'bg-primary/50',
          states[s.id] === 'upcoming' && 'bg-border',
        )}
      ></li>
    {/each}
  </ol>
{/snippet}

{#snippet kicker()}
  <div
    class={cn('flex items-center gap-3', onboarding && 'max-sm:flex-wrap max-sm:gap-2 max-sm:pe-6')}
  >
    {@render dots()}
    <span class="text-xs font-semibold sm:hidden">{title}</span>
    <!-- A page after the steps (a flow's Done) is not one of them: no "Step n of m". -->
    {#if afterSteps}
      <p class="text-muted-foreground text-xs" data-slot="step-kicker">Done</p>
    {:else}
      <p class="text-muted-foreground text-xs" data-slot="step-kicker">
        Step {index + 1} of {steps.length}
      </p>
    {/if}
  </div>
{/snippet}

{#snippet frame()}
  {#if !page}{@render rail()}{/if}
  <div
    class={cn(
      'bg-background flex min-h-0 min-w-0 flex-1 flex-col',
      page && 'px-4 pt-2 pb-3 sm:pt-5',
    )}
  >
    {#if page}
      <div class={cn(pageWidth, 'mb-4 shrink-0 sm:mb-5')}>
        <div class="flex items-center gap-1">
          <span class="font-display shrink-0 text-[15px] font-bold">{title}</span>
          {#if steps[0]?.summary && current !== 'connect'}
            <span
              class="text-muted-foreground min-w-0 [overflow-wrap:anywhere] text-[13px]"
              title={steps[0].summary}
            >
              · {steps[0].summary}
            </span>
          {/if}
          <button
            type="button"
            aria-label={afterSteps
              ? 'Setup progress, done'
              : `Setup progress, step ${index + 1} of ${steps.length}`}
            aria-expanded={expanded}
            onclick={() => (expanded = !expanded)}
            class="text-muted-foreground hover:text-foreground ms-auto flex h-11 shrink-0 items-center gap-1 rounded-md px-1 text-[13px]"
          >
            <span data-slot="step-kicker">
              {afterSteps ? 'Done' : 'Step ' + (index + 1) + ' of ' + steps.length}
            </span>
            <ChevronDown class={cn('size-3.5', expanded && 'rotate-180')} aria-hidden="true" />
          </button>
          <DialogPrimitive.Close
            class="text-muted-foreground hover:text-foreground -me-3 grid size-11 shrink-0 place-items-center rounded-md"
            data-slot="dialog-close"
          >
            <X class="size-4" aria-hidden="true" /><span class="sr-only">{t('common.close')}</span>
          </DialogPrimitive.Close>
        </div>
        <div class="bg-border h-1 overflow-hidden rounded-full" aria-hidden="true">
          <div
            class="bg-primary h-full"
            style:width={afterSteps ? '100%' : ((index + 1) * 100) / steps.length + '%'}
          ></div>
        </div>
        {#if expanded}{@render rail()}{/if}
      </div>
    {:else if onboarding}
      <!-- Reserve space for Close so it never covers a field while scrolling. -->
      <div class="shrink-0 px-5 pt-5 max-sm:pb-2 sm:px-6">
        <div class={pageWidth}>{@render kicker()}</div>
      </div>
    {/if}
    <div
      data-step-body
      class={cn(
        'min-h-0 overflow-y-auto pb-4 [overflow-wrap:anywhere]',
        page ? '-mx-2 px-2' : 'flex-1 px-5 sm:px-6',
        !onboarding && !page && 'pt-5',
      )}
    >
      <div class={pageWidth}>
        {#if !onboarding && !page}{@render kicker()}{/if}
        {#if page && current === 'node' && step?.note}
          <p class="text-muted-foreground mb-1 text-xs">{step.note}</p>
        {/if}
        {#if phone.current}{@render toggle('mt-3 mb-4')}{/if}
        <DialogPrimitive.Title
          bind:ref={headingEl}
          tabindex={-1}
          class={cn(
            'font-display mt-0.5 mb-1 text-[22px] leading-tight font-bold outline-none',
            page && 'tracking-tight sm:text-2xl',
          )}
        >
          {heading ?? step?.title ?? title}
        </DialogPrimitive.Title>
        {#if description}
          <DialogPrimitive.Description
            class={page ? 'text-muted-foreground text-sm' : 'text-body text-[13.5px]'}
          >
            {description}
          </DialogPrimitive.Description>
        {:else}
          <DialogPrimitive.Description class="sr-only">{title}</DialogPrimitive.Description>
        {/if}
        <div class="mt-4">{@render children()}</div>
        {#if note}<p class={cn('text-muted-foreground mt-4 text-xs', !page && 'sm:hidden')}>
            {note}
          </p>{/if}
      </div>
    </div>
    {#if onBack || onContinue || footerNote || footerActions}
      <div
        class={cn('shrink-0', page ? 'pt-1' : 'border-t px-5 py-3 sm:px-6')}
        data-slot="step-footer"
      >
        <div class={cn('flex flex-wrap items-center gap-2', pageWidth)}>
          {#if onBack}
            <Button
              variant="ghost"
              class={page ? 'text-primary -ms-3' : 'text-muted-foreground'}
              onclick={onBack}
            >
              {backLabel}
            </Button>
          {/if}
          <div
            class={cn(
              'ms-auto flex min-w-0 max-w-full flex-wrap items-center justify-end gap-2 [overflow-wrap:anywhere] [&_button]:h-auto [&_button]:min-h-9 [&_button]:max-w-full [&_button]:whitespace-normal',
              page && '[&_button]:min-h-9 max-sm:[&_button]:min-h-11',
            )}
          >
            {#if footerNote}
              <span class="text-muted-foreground text-[12.5px]">{@render footerNote()}</span>
            {/if}
            {#if footerActions}{@render footerActions()}{/if}
            {#if onContinue}
              <Button onclick={onContinue} disabled={continueDisabled || continueBusy}>
                {#if continueBusy}<LoaderCircle class="animate-spin" aria-hidden="true" />{/if}
                {continueLabel}
              </Button>
            {/if}
          </div>
        </div>
      </div>
    {/if}
  </div>
{/snippet}

<!-- Keep onboarding fields mounted when resizing across the phone breakpoint. -->
{#if phone.current && !onboarding && !page}
  <Sheet.Root bind:open {onOpenChange}>
    <Sheet.Content
      side="bottom"
      class="h-dvh gap-0 p-0"
      data-slot="step-dialog"
      onOpenAutoFocus={focusHeading}
    >
      {@render frame()}
    </Sheet.Content>
  </Sheet.Root>
{:else}
  <Dialog.Root bind:open {onOpenChange}>
    <Dialog.Content
      showCloseButton={!page}
      onOpenAutoFocus={focusHeading}
      data-slot="step-dialog"
      class={cn(
        DIALOG_FIT,
        onboardingStyle,
        onboarding &&
          !page &&
          'max-sm:inset-0 max-sm:h-dvh max-sm:min-h-0 max-sm:max-h-none max-sm:max-w-none max-sm:translate-none max-sm:grid-cols-1 max-sm:rounded-none max-sm:ring-0 max-sm:[&_[data-slot=dialog-close]]:top-0 max-sm:[&_[data-slot=dialog-close]]:min-w-11',
        // One row held to the dialog's height: a long step scrolls inside the
        // pane and the footer stays in view (an auto row grew past it).
        'grid max-h-[min(40rem,calc(100dvh-2rem))] min-h-[min(26rem,calc(100dvh-2rem))] grid-cols-[230px_minmax(0,1fr)] grid-rows-[minmax(0,1fr)] gap-0 overflow-hidden rounded-[14px] p-0 sm:max-w-[860px]',
        // The whole page: the window, edge to edge (nothing shows behind it).
        page &&
          'inset-0 h-dvh min-h-0 max-h-none w-full max-w-none translate-x-0 translate-y-0 grid-cols-1 rounded-none ring-0 data-closed:zoom-out-100 data-open:zoom-in-100 sm:max-w-none',
      )}
    >
      {@render frame()}
    </Dialog.Content>
  </Dialog.Root>
{/if}
