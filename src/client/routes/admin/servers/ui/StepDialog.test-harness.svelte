<script lang="ts">
  /** Test-only: a StepDialog open on a given step, with a body naming that step. */
  import StepDialog from './StepDialog.svelte';
  import type { StepDialogStep } from './parts';
  import type { StepDialogMode } from './StepDialog.svelte';

  interface Props {
    steps: StepDialogStep[];
    current: string;
    running?: boolean;
    onBack?: () => void;
    onContinue?: () => void;
    onStep?: (id: string) => void;
    mode?: StepDialogMode;
  }
  let { steps, current, running = false, onBack, onContinue, onStep, mode }: Props = $props();
  let open = $state(true);
</script>

<StepDialog
  bind:open
  title="Set up FCP"
  {steps}
  {current}
  {running}
  {onBack}
  {onContinue}
  {onStep}
  {mode}
>
  <p>Body of {current}</p>
</StepDialog>
