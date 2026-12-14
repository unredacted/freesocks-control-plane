<script lang="ts">
  /**
   * The SNIs tab's Action needed card: one ProblemRow per SNI and reason
   * (lib/snisModel.ts sniProblems), worst first. A row opens into why it
   * matters and its fix as buttons (the first is the primary one); the page
   * that draws the card runs the fix (`onFix`). The first few rows show; the
   * rest are one click away. Nothing to do draws nothing.
   *
   * Props:
   *   problems   lib/snisModel.ts SniProblem[]
   *   busy       a fix is running: the buttons wait
   *   onFix      (problem, fix) => void
   *   first?     rows shown before "Show all" (default 5)
   */
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import { Button } from '@client/components/ui/button';
  import Card from '../../servers/ui/Card.svelte';
  import { sniAlert as identify } from './lib/snisReader.svelte';
  import { partitionAlerts, useAcknowledgments } from '../../servers/lib/acknowledgments.svelte';
  import Acknowledge from '../../servers/ui/Acknowledge.svelte';
  import Acknowledged from '../../servers/ui/Acknowledged.svelte';
  import ProblemRow from '../../servers/ui/ProblemRow.svelte';
  import { fixLabel, type SniFix, type SniProblem } from './lib/snisModel';

  interface Props {
    problems: readonly SniProblem[];
    busy?: boolean;
    onFix: (p: SniProblem, fix: SniFix) => void;
    first?: number;
  }
  let { problems: raw, busy = false, onFix, first = 5 }: Props = $props();

  const prefs = useAcknowledgments();
  const queue = $derived(partitionAlerts(raw, identify, prefs()));
  const problems = $derived(queue.pending);
  let all = $state(false);
  let shown = $derived(all ? problems : problems.slice(0, first));
  let critical = $derived(problems.some((p) => p.severity === 'critical'));
</script>

{#snippet more()}
  <Button variant="ghost" size="sm" class="-my-1" onclick={() => (all = !all)}>
    {all ? 'Show fewer' : `Show all ${problems.length}`}
  </Button>
{/snippet}

{#if raw.length > 0}
  <Card
    label={problems.length ? 'Action needed' : 'Alerts'}
    icon={CircleAlert}
    count={problems.length || null}
    countTone={critical ? 'bad' : 'warn'}
    foot={problems.length > first ? more : undefined}
  >
    {#each shown as p (p.id)}
      <ProblemRow
        severity={p.severity}
        title={p.title}
        subject={p.subject}
        fact={p.fact}
        since={p.since}
      >
        {#snippet body()}
          <p class="text-muted-foreground text-sm">{p.why}</p>
          <div class="mt-3 flex flex-wrap gap-2">
            {#each p.fixes as fix, i (fix)}
              <Button
                size="sm"
                variant={i === 0 ? 'default' : 'outline'}
                disabled={busy}
                onclick={() => onFix(p, fix)}
              >
                {fixLabel(p, fix)}
              </Button>
            {/each}
          </div>
          <Acknowledge items={[identify(p)]} />
        {/snippet}
      </ProblemRow>
    {/each}
    <Acknowledged items={queue.acknowledged} />
  </Card>
{/if}
