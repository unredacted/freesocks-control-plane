<script lang="ts">
  /**
   * One optional question for a member back on a key they have not used for two
   * weeks: what was the main reason? (docs/privacy.md §7c). Sits right under the
   * key, never above it. Who sees it is lib/returnQuestion.ts `shouldAskReturning`.
   *
   * It shows once, then this browser rests for 90 days whatever the member did.
   * The decision is taken once per page visit: making a new key, or using it,
   * while the card is open does not take it away mid-answer.
   *
   * Skipping is one tap and asks nothing else. An answer that says the service
   * failed them is followed by a way to the help on this page.
   *
   * Props: ask (the rules say so now), onHelp (open "Trouble connecting?").
   */
  import { untrack } from 'svelte';
  import { Button } from '@client/components/ui/button';
  import { getLocale, t } from '../lib/i18n/index.svelte';
  import { rememberAsked, sendReturnCount, shuffledAnswers } from '../lib/returnQuestion';
  import {
    RETURN_ANSWERS_FAILED,
    isReturnQuestionLocale,
    type ReturnAnswer,
  } from '@shared/contracts/returnQuestion';

  interface Props {
    ask: boolean;
    onHelp?: () => void;
  }
  let { ask, onHelp }: Props = $props();

  const LABELS: Record<ReturnAnswer, () => string> = {
    'could-not-connect': () => t('returnQuestion.answer.couldNotConnect'),
    'stopped-working': () => t('returnQuestion.answer.stoppedWorking'),
    'too-slow': () => t('returnQuestion.answer.tooSlow'),
    'no-need': () => t('returnQuestion.answer.noNeed'),
    'prefer-other': () => t('returnQuestion.answer.preferOther'),
    'not-sure-safe': () => t('returnQuestion.answer.notSureSafe'),
    other: () => t('returnQuestion.answer.other'),
  };

  let phase = $state<'idle' | 'asking' | 'sending' | 'done' | 'closed'>('idle');
  let picked = $state<ReturnAnswer | null>(null);
  let failed = $state(false);
  let heading = $state<HTMLElement>();
  const answers = shuffledAnswers();

  $effect(() => {
    if (!ask) return;
    untrack(() => {
      if (phase !== 'idle') return;
      // Nothing kept = it would come back on every visit: then never show it.
      if (!rememberAsked(Date.now())) {
        phase = 'closed';
        return;
      }
      phase = 'asking';
      void sendReturnCount('shown', getLocale());
    });
  });

  // A switch to a language nobody has translated the card into hides it.
  const visible = $derived(
    (phase === 'asking' || phase === 'sending' || phase === 'done') &&
      isReturnQuestionLocale(getLocale()),
  );

  function skip() {
    phase = 'closed';
    void sendReturnCount('skipped', getLocale());
  }

  async function send(e: SubmitEvent) {
    e.preventDefault();
    if (!picked || phase !== 'asking') return;
    phase = 'sending';
    failed = false;
    if (await sendReturnCount(picked, getLocale())) {
      phase = 'done';
      // The form the focus was in is gone: say what replaced it.
      queueMicrotask(() => heading?.focus());
    } else {
      failed = true;
      phase = 'asking';
    }
  }
</script>

{#if visible}
  <section class="panel" aria-labelledby="return-question-title">
    <h2
      id="return-question-title"
      bind:this={heading}
      tabindex="-1"
      class="text-lg font-bold outline-none"
    >
      {phase === 'done' ? t('returnQuestion.thanksTitle') : t('returnQuestion.title')}
    </h2>
    {#if phase === 'done'}
      <p class="mt-1 text-sm">{t('returnQuestion.thanksBody')}</p>
      {#if onHelp && picked && RETURN_ANSWERS_FAILED.includes(picked)}
        <p class="mt-3 text-sm">{t('returnQuestion.helpBody')}</p>
        <Button variant="outline" size="lg" class="mt-3" onclick={onHelp}>
          {t('returnQuestion.helpAction')}
        </Button>
      {/if}
    {:else}
      <form onsubmit={send}>
        <fieldset disabled={phase === 'sending'}>
          <legend class="mt-1 mb-2 text-sm">{t('returnQuestion.question')}</legend>
          <div class="space-y-1">
            {#each answers as value (value)}
              <label
                class="hover:bg-accent/50 flex min-h-11 cursor-pointer items-center gap-3 rounded-md px-2 py-2"
              >
                <input
                  type="radio"
                  name="return-question"
                  {value}
                  checked={picked === value}
                  onchange={() => (picked = value)}
                  class="size-4 shrink-0 accent-current"
                />
                <span class="text-sm">{LABELS[value]()}</span>
              </label>
            {/each}
          </div>
        </fieldset>
        {#if failed}
          <p class="text-destructive mt-2 text-sm" role="alert">{t('returnQuestion.failed')}</p>
        {/if}
        <div class="mt-3 flex flex-wrap gap-2">
          <Button type="submit" size="lg" disabled={!picked || phase === 'sending'}>
            {t('returnQuestion.send')}
          </Button>
          <Button variant="ghost" size="lg" onclick={skip} disabled={phase === 'sending'}>
            {t('returnQuestion.skip')}
          </Button>
        </div>
        <p class="text-muted-foreground mt-3 text-sm">{t('returnQuestion.privacy')}</p>
      </form>
    {/if}
  </section>
{/if}
