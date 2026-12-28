<script lang="ts">
  /**
   * Admin → Telemetry: what returning members said (docs/privacy.md §7c).
   * Running totals only, so there is nothing to open behind a number. The
   * switch is with the other collection settings on this page.
   *
   * Props: on (the switch as saved; null = not loaded).
   */
  import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
  } from '@client/components/ui/card';
  import { Skeleton } from '@client/components/ui/skeleton';
  import InlineError from '../../components/InlineError.svelte';
  import { apiErrorMessage } from '../../lib/errors';
  import { adminReturnQuestionQuery } from '../../lib/queries';
  import { tEn } from '../../lib/i18n/index.svelte';
  import {
    RETURN_ANSWERS,
    RETURN_ANSWERS_FAILED,
    RETURN_ANSWERS_MOVED_ON,
    type ReturnAnswer,
  } from '@shared/contracts/returnQuestion';

  let { on }: { on: boolean | null } = $props();
  const query = adminReturnQuestionQuery();

  const LABELS: Record<ReturnAnswer, string> = {
    'could-not-connect': tEn('returnQuestion.answer.couldNotConnect'),
    'stopped-working': tEn('returnQuestion.answer.stoppedWorking'),
    'too-slow': tEn('returnQuestion.answer.tooSlow'),
    'no-need': tEn('returnQuestion.answer.noNeed'),
    'prefer-other': tEn('returnQuestion.answer.preferOther'),
    'not-sure-safe': tEn('returnQuestion.answer.notSureSafe'),
    other: tEn('returnQuestion.answer.other'),
  };

  type Totals = Record<string, number>;
  /**
   * Under 5 is never spelled out: a rare answer should not point at one person.
   * Every other figure on the card is worked out from `visible`, which leaves
   * those answers out, so no total, share or group gives a hidden count away.
   */
  const FLOOR = 5;
  const rare = (n: number) => n > 0 && n < FLOOR;
  const shown = (n: number) => (rare(n) ? `fewer than ${FLOOR}` : String(n));
  const visible = (t: Totals): Totals =>
    Object.fromEntries(Object.entries(t).filter(([, n]) => !rare(n)));
  const sum = (t: Totals, keys: readonly string[]) => keys.reduce((n, k) => n + (t[k] ?? 0), 0);
  const answered = (t: Totals) => sum(t, RETURN_ANSWERS);
  /** Languages in tens: exact ones would add up to the total the card leaves out. */
  const tens = (n: number) => (n < 10 ? 'under 10' : `${Math.floor(n / 10) * 10} or more`);
  /** Shares wait for enough answers to mean something. */
  const MIN_FOR_SHARE = 20;
  const share = (n: number, all: number) =>
    all < MIN_FOR_SHARE ? '' : `${Math.round((n / all) * 100)}%`;
  /** Half the width of a 95% range, in points, at its widest. */
  const margin = (all: number) => Math.round((0.98 / Math.sqrt(all)) * 100);
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-base">Why people had stopped</CardTitle>
    <CardDescription>
      Answers from members who came back to a key unused for two weeks. People who never came back
      are not in here. Anyone could send a false answer, so be careful with a sudden jump.
    </CardDescription>
  </CardHeader>
  <CardContent class="space-y-4 text-sm">
    {#if query.isPending}
      <Skeleton class="h-24 w-full" />
    {:else if query.isError}
      <InlineError message={apiErrorMessage(query.error)} />
    {:else if query.data}
      {@const t = query.data.totals}
      {@const seen = visible(t)}
      {@const all = answered(seen)}
      {@const someHidden = RETURN_ANSWERS.some((a) => rare(t[a] ?? 0))}
      {#if on === false}
        <p class="text-muted-foreground">
          The question is off. Turn it on under Collection settings below.
        </p>
      {/if}
      {#if query.data.since === null}
        {#if on !== false}<p class="text-muted-foreground">No answers yet.</p>{/if}
      {:else}
        <p>
          Since the week of {query.data.since}: shown {shown(t.shown ?? 0)}, skipped
          {shown(t.skipped ?? 0)}, answered {all}{someHidden
            ? `, not counting reasons picked fewer than ${FLOOR} times`
            : ''}.
          {#if all >= MIN_FOR_SHARE}
            Shares are right to within about {margin(all)} points.
          {/if}
        </p>
        <div class="overflow-x-auto">
          <table class="w-full text-sm">
            <thead>
              <tr class="border-border text-muted-foreground border-b text-xs">
                <th class="py-1.5 pe-4 text-start font-medium">Main reason</th>
                <th class="py-1.5 pe-4 text-start font-medium">Answers</th>
                <th class="py-1.5 text-start font-medium">Share</th>
              </tr>
            </thead>
            <tbody>
              {#each RETURN_ANSWERS as a (a)}
                <tr class="border-border/50 border-b">
                  <td class="py-1.5 pe-4">{LABELS[a]}</td>
                  <td class="py-1.5 pe-4 tabular-nums">{shown(t[a] ?? 0)}</td>
                  <td class="py-1.5 tabular-nums">
                    {rare(t[a] ?? 0) ? '' : share(t[a] ?? 0, all)}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        {#if all >= MIN_FOR_SHARE}
          <p>
            It failed them: <strong>{share(sum(seen, RETURN_ANSWERS_FAILED), all)}</strong>. They
            moved on without a fault:
            <strong>{share(sum(seen, RETURN_ANSWERS_MOVED_ON), all)}</strong>.
          </p>
        {/if}
        {#if query.data.byLanguage.length > 1}
          <p class="text-muted-foreground">
            Answers by page language:
            {query.data.byLanguage
              .map((l) => `${l.language} ${tens(answered(l.totals))}`)
              .join(', ')}.
          </p>
        {/if}
      {/if}
    {/if}
  </CardContent>
</Card>
