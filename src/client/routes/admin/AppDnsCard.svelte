<script lang="ts">
  /**
   * DNS resolvers in app configs (Settings): the addresses the subscription
   * templates name. The server refuses anything that is not a public IPv4
   * address and takes a save whole or not at all; a change reaches every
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

  let direct = $state('');
  let tunnel = $state('');
  let init = $state(false);

  function fill(v: AdminTemplateDns) {
    direct = v.direct.join(', ');
    tunnel = v.tunnel;
  }
  $effect(() => {
    if (view && !init) {
      fill(view);
      init = true;
    }
  });

  /** The list as typed: commas, spaces or new lines between addresses. */
  const directList = $derived(
    direct
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const atDefaults = $derived(
    !!view &&
      view.direct.join(',') === view.defaults.direct.join(',') &&
      view.tunnel === view.defaults.tunnel,
  );
  const dirty = $derived(
    !!view && (directList.join(',') !== view.direct.join(',') || tunnel.trim() !== view.tunnel),
  );

  const save = createMutation(() => ({
    mutationFn: (body: { direct: string[]; tunnel: string } | { reset: true }) =>
      apiClient.patch('/api/v1/admin/template-dns', body, AdminTemplateDns),
    onSuccess: (updated) => {
      fill(updated);
      qc.setQueryData(queryKeys.adminTemplateDns, updated);
      toast.success('Resolvers saved', {
        description: 'Backends get the new templates within a few minutes.',
      });
    },
    onError: (err) => {
      toast.error('Could not save the resolvers', { description: apiErrorMessage(err) });
    },
  }));
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-base">DNS resolvers in app configs</CardTitle>
    <CardDescription>
      The resolvers named in the configs members import into sing-box, Mihomo, Clash and Stash apps.
      Public IPv4 addresses only. A change updates every backend within a few minutes and reaches a
      member the next time their app refreshes.
    </CardDescription>
  </CardHeader>
  <CardContent class="space-y-3 text-sm">
    <div class="grid gap-3 sm:grid-cols-2">
      <div>
        <label class="text-xs text-muted-foreground mb-1 block" for="app-dns-direct">
          Before connecting (1 to 4, in order)
        </label>
        <Input
          id="app-dns-direct"
          placeholder={view?.defaults.direct.join(', ') ?? ''}
          bind:value={direct}
          autocomplete="off"
          spellcheck={false}
        />
        <p class="text-xs text-muted-foreground mt-1">
          Asked in plain DNS on the member’s own network to find a server. Mihomo apps ask every one
          at once, and ask them through the tunnel for everything else. sing-box apps use the first.
          One is enough. A resolver that only offers encrypted DNS will not work here.
        </p>
      </div>
      <div>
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
          Asked by sing-box apps over DNS over TLS, once connected. It must offer DNS over TLS with
          a certificate for its own address.
        </p>
      </div>
    </div>
    <div class="flex flex-wrap justify-end gap-2">
      <Button
        variant="outline"
        onclick={() => save.mutate({ reset: true })}
        disabled={save.isPending || !init || atDefaults}
      >
        Reset to defaults
      </Button>
      <Button
        onclick={() => save.mutate({ direct: directList, tunnel: tunnel.trim() })}
        disabled={save.isPending || !init || !dirty}
      >
        {save.isPending ? 'Saving…' : 'Save resolvers'}
      </Button>
    </div>
  </CardContent>
</Card>
