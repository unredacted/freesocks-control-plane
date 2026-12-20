<script lang="ts">
  import CapWidget from '../../../src/client/components/CapWidget.svelte';

  const siteKey = new URLSearchParams(location.search).get('siteKey')!;
  let widget: CapWidget;
  let token = $state('');
</script>

<CapWidget bind:this={widget} apiEndpoint="/cap" {siteKey} onVerify={(value) => (token = value)} />
<output data-testid="token">{token}</output>
<button onclick={() => widget.reset()}>Retry submission</button>
<!-- Typing targets for the Strict test: one ordinary field, one marked like
     FCP's account-number and code inputs. -->
<input data-testid="plain" aria-label="plain" />
<input data-testid="secret" aria-label="secret" data-cap-sensitive />
