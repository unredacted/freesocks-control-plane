<script lang="ts">
  import { z } from 'zod';
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
  import { Skeleton } from '@client/components/ui/skeleton';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import AdminLayout from './AdminLayout.svelte';
  import { Button } from '@client/components/ui/button';
  import CreateTokenModal from './CreateTokenModal.svelte';
  import RevealModal from './RevealModal.svelte';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { formatDateTime } from '../../lib/i18n/format';
  import AdminListState from './AdminListState.svelte';
  import { adminTokensQuery, queryKeys } from '../../lib/queries';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { untrack } from 'svelte';
  import { router } from '../../stores/router.svelte';
  import { setSearchParams } from '../../lib/urlState.svelte';
  import { NEW_TOKEN_PARAMS, parseNewTokenParams, type NewTokenPrefill } from './tokenPrefill';
  import { isNodeToken, tokenLifetime, type TokenLifetime } from '@shared/tokenLifetime';
  import type { TokenSummary } from '@shared/contracts/tokens';

  const tokens = adminTokensQuery();
  const qc = useQueryClient();

  const ms = (iso: string | null) => (iso ? Date.parse(iso) : null);
  // The same rules as the operator alerts (src/shared/tokenLifetime.ts).
  function lifetimeOf(t: TokenSummary): TokenLifetime {
    return tokenLifetime({
      scopes: t.scopes,
      expiresAt: ms(t.expiresAt),
      lastUsedAt: ms(t.lastUsedAt),
      revokedAt: ms(t.revokedAt),
      minterActive: t.minterActive,
      replaced: t.replaced,
    });
  }
  const daysWords = (n: number) => (n === 0 ? 'today' : n === 1 ? 'in 1 day' : `in ${n} days`);
  const flagged = $derived(
    (tokens.data ?? []).map(lifetimeOf).filter((l) => l.warning !== null).length,
  );

  let creating = $state(false);
  let prefill = $state<NewTokenPrefill | null>(null);

  // `?new=1&scope=...&name=...` (tokenPrefill.ts) opens the create dialog
  // prefilled, then the params are dropped so a reload does not reopen it.
  $effect(() => {
    const wanted = parseNewTokenParams(router.searchParams);
    if (!wanted) return;
    untrack(() => {
      prefill = wanted;
      creating = true;
      setSearchParams(Object.fromEntries(NEW_TOKEN_PARAMS.map((k) => [k, null])));
    });
  });

  function closeCreate() {
    creating = false;
    prefill = null;
  }
  let revealed = $state<{ plaintext: string; name: string } | null>(null);
  let pendingRevoke = $state<{ id: string; name: string } | null>(null);

  const revoke = createMutation(() => ({
    mutationFn: (vars: { id: string; name: string }) =>
      apiClient.delete(`/api/v1/admin/tokens/${vars.id}`, z.object({ ok: z.boolean() })),
    onSuccess: (_data, vars) => {
      void qc.invalidateQueries({ queryKey: queryKeys.adminTokens });
      pendingRevoke = null;
      toast.success(`Token "${vars.name}" revoked`);
    },
    onError: (err) => {
      toast.error('Revoke failed', { description: apiErrorMessage(err) });
    },
  }));
</script>

<AdminLayout>
  <div class="flex items-center justify-between mb-6">
    <h1 class="text-2xl font-bold">API tokens</h1>
    <Button onclick={() => (creating = true)}>Create token</Button>
  </div>

  <p class="text-sm text-muted-foreground mb-4">
    Bearer tokens for service consumers. Send as
    <code class="bg-muted px-1 py-0.5 rounded text-xs"> Authorization: Bearer fsv1_... </code>
  </p>
  <p class="text-sm text-muted-foreground mb-4">
    A token with an admin scope made here expires within a year. Every token but a node's own
    (admin:edges:register) stops working when the admin who made it is deactivated.
  </p>

  {#if flagged > 0}
    <div
      class="mb-4 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm"
      data-testid="token-warnings"
    >
      {flagged === 1 ? 'One token in use needs' : `${flagged} tokens in use need`} attention: see the
      notes below.
    </div>
  {/if}

  {#if tokens.isPending}
    <div class="space-y-3">
      {#each Array(3) as _, i (i)}
        <Card>
          <CardHeader><Skeleton class="h-6 w-64" /></CardHeader>
          <CardContent class="space-y-2">
            <Skeleton class="h-4 w-1/2" />
            <Skeleton class="h-4 w-3/4" />
            <Skeleton class="h-7 w-20" />
          </CardContent>
        </Card>
      {/each}
    </div>
  {:else if tokens.isError}
    <AdminListState error={tokens.error} onRetry={() => void tokens.refetch()} />
  {:else}
    <div class="space-y-3">
      {#if (tokens.data?.length ?? 0) === 0}
        <AdminListState emptyText="No tokens yet." />
      {/if}
      {#each tokens.data ?? [] as tok (tok.id)}
        {@const life = lifetimeOf(tok)}
        <Card>
          <CardHeader>
            <CardTitle class="text-lg flex items-center justify-between">
              <span>
                {tok.name}
                <code class="text-xs text-muted-foreground font-mono ml-2">{tok.tokenPrefix}…</code>
              </span>
              {#if life.status === 'revoked'}
                <span class="text-xs px-2 py-1 rounded bg-destructive/15 text-destructive">
                  Revoked
                </span>
              {:else if life.status === 'expired'}
                <span class="text-xs px-2 py-1 rounded bg-muted text-muted-foreground">
                  Expired
                </span>
              {:else if life.status === 'minter_inactive'}
                <span class="text-xs px-2 py-1 rounded bg-destructive/15 text-destructive">
                  Stopped
                </span>
              {:else if life.status === 'replaced'}
                <span class="text-xs px-2 py-1 rounded bg-muted text-muted-foreground">
                  Replaced
                </span>
              {:else if life.warning === 'expiring'}
                <span class="text-xs px-2 py-1 rounded bg-amber-500/15 text-amber-600">
                  Expires {daysWords(life.daysLeft ?? 0)}
                </span>
              {:else}
                <span class="text-xs px-2 py-1 rounded bg-emerald-500/15 text-emerald-500">
                  Active
                </span>
              {/if}
            </CardTitle>
          </CardHeader>
          <CardContent class="text-sm space-y-1">
            <div class="flex flex-wrap gap-1">
              {#each tok.scopes as s (s)}
                <span class="text-xs px-2 py-0.5 rounded bg-secondary text-secondary-foreground">
                  {s}
                </span>
              {/each}
            </div>
            <div class="text-muted-foreground">
              Created {formatDateTime(tok.createdAt)}
              {#if tok.lastUsedAt}
                · last used {formatDateTime(tok.lastUsedAt)}
              {/if}
              {#if tok.expiresAt}
                · expires {formatDateTime(tok.expiresAt)}
              {/if}
            </div>
            {#if life.status === 'minter_inactive'}
              <p class="text-destructive">
                The admin who made it was deactivated, so it no longer works. Make a new token for
                whatever used it, then revoke this one.
              </p>
            {:else if life.warning === 'expiring' && isNodeToken(tok.scopes)}
              <p class="text-amber-600">
                It was used in the last 30 days and expires {daysWords(life.daysLeft ?? 0)}. Run the
                node role on that node: each run renews the token the one-line installer gave it. A
                node token made here needs a new one.
              </p>
            {:else if life.warning === 'expiring'}
              <p class="text-amber-600">
                It was used in the last 30 days and expires {daysWords(life.daysLeft ?? 0)}. Make a
                new token and switch to it before then.
              </p>
            {:else if life.status === 'replaced'}
              <p class="text-muted-foreground">
                A renewal replaced it and the new token is in use. It stops on its own within a day.
              </p>
            {/if}
            {#if !tok.revokedAt}
              <Button
                size="sm"
                variant="destructive"
                onclick={() => (pendingRevoke = { id: tok.id, name: tok.name })}
                class="mt-2"
              >
                Revoke
              </Button>
            {/if}
          </CardContent>
        </Card>
      {/each}
    </div>
  {/if}

  {#if creating}
    <CreateTokenModal
      initialName={prefill?.name}
      initialScopes={prefill?.scopes}
      initialServers={prefill?.servers}
      initialNodes={prefill?.nodes}
      onClose={closeCreate}
      onCreated={(plaintext, name) => {
        revealed = { plaintext, name };
        closeCreate();
        void qc.invalidateQueries({ queryKey: queryKeys.adminTokens });
      }}
    />
  {/if}

  {#if revealed}
    <RevealModal open={true} token={revealed} onClose={() => (revealed = null)} />
  {/if}

  <AlertDialog.Root
    open={!!pendingRevoke}
    onOpenChange={(o) => (o ? null : (pendingRevoke = null))}
  >
    <AlertDialog.Content>
      <AlertDialog.Header>
        <AlertDialog.Title>Revoke "{pendingRevoke?.name}"?</AlertDialog.Title>
        <AlertDialog.Description>
          Any clients using this token will be locked out immediately. This cannot be undone.
        </AlertDialog.Description>
      </AlertDialog.Header>
      <AlertDialog.Footer>
        <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
        <AlertDialog.Action
          onclick={() => pendingRevoke && revoke.mutate(pendingRevoke)}
          disabled={revoke.isPending}
        >
          {revoke.isPending ? 'Revoking…' : 'Revoke'}
        </AlertDialog.Action>
      </AlertDialog.Footer>
    </AlertDialog.Content>
  </AlertDialog.Root>
</AdminLayout>
