<script lang="ts">
  /**
   * DNS in app configs (Settings): the tunnel resolver the subscription
   * templates name. The configs name no resolver for the member's own
   * network: apps find a server with the device's own DNS. The server refuses
   * anything that is not a public IPv4 address; a change reaches every
   * backend's templates within minutes.
   */
  import {
    Card,
    CardHeader,
    CardTitle,
    CardDescription,
    CardContent,
  } from '@client/components/ui/card';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { adminTemplateDnsQuery, queryKeys } from '../../lib/queries';
  import { AdminTemplateDns } from '../../../shared/contracts/admin';

  const qc = useQueryClient();
  const query = adminTemplateDnsQuery();
  const view = $derived(query.data ?? null);

  let tunnel = $state('');
  let init = $state(false);

  function fill(v: AdminTemplateDns) {
    tunnel = v.tunnel;
  }
  $effect(() => {
    if (view && !init) {
      fill(view);
      init = true;
    }
  });

  const atDefaults = $derived(!!view && view.tunnel === view.defaults.tunnel);
  const dirty = $derived(!!view && tunnel.trim() !== view.tunnel);

  const save = createMutation(() => ({
    mutationFn: (body: { tunnel: string } | { reset: true }) =>
      apiClient.patch('/api/v1/admin/template-dns', body, AdminTemplateDns),
    onSuccess: (updated) => {
      fill(updated);
      qc.setQueryData(queryKeys.adminTemplateDns, updated);
      toast.success('Resolver saved', {
        description: 'Backends get the new templates within a few minutes.',
      });
    },
    onError: (err) => {
      toast.error('Could not save the resolver', { description: apiErrorMessage(err) });
    },
  }));
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-base">DNS in app configs</CardTitle>
    <CardDescription>
      Apps find a server with the device’s own DNS: the configs name no resolver for the member’s
      network. The one resolver set here is asked through the tunnel. A change updates every backend
      within a few minutes and reaches a member the next time their app refreshes. A backend with
      Node DNS on (Servers, Backends) sends this DNS to its nodes instead.
    </CardDescription>
  </CardHeader>
  <CardContent class="space-y-3 text-sm">
    <div class="max-w-sm">
      <label class="text-xs text-muted-foreground mb-1 block" for="app-dns-tunnel">
        Through the tunnel
      </label>
      <Input
        id="app-dns-tunnel"
        placeholder={view?.defaults.tunnel ?? ''}
        bind:value={tunnel}
        autocomplete="off"
        spellcheck={false}
      />
      <p class="text-xs text-muted-foreground mt-1">
        A public IPv4 address. Asked from the node, never from the member’s network, for what an app
        cannot answer itself. sing-box apps use DNS over TLS, so it needs a certificate for its own
        address.
      </p>
    </div>
    <div class="flex flex-wrap justify-end gap-2">
      <Button
        variant="outline"
        onclick={() => save.mutate({ reset: true })}
        disabled={save.isPending || !init || atDefaults}
      >
        Reset to default
      </Button>
      <Button
        onclick={() => save.mutate({ tunnel: tunnel.trim() })}
        disabled={save.isPending || !init || !dirty}
      >
        {save.isPending ? 'Saving…' : 'Save resolver'}
      </Button>
    </div>
  </CardContent>
</Card>
