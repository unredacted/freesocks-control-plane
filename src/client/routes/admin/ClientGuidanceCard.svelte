<script lang="ts">
  /**
   * Admin → Client apps: the wording of the member "Not recommended" app group
   * (src/shared/clientRecommendation.ts). Each field starts blank = the
   * member's translated default (shown here as the placeholder, in English);
   * a filled field is shown word for word in every language.
   */
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { adminClientGuidanceQuery, queryKeys } from '../../lib/queries';
  import { ClientGuidanceResponse } from '../../../shared/contracts/admin';
  import {
    CLIENT_GUIDANCE_FIELDS,
    CLIENT_GUIDANCE_MAX,
    type ClientGuidanceField,
  } from '../../../shared/clientRecommendation';
  import AdminListState from './AdminListState.svelte';

  const guidance = adminClientGuidanceQuery();
  const qc = useQueryClient();

  const GROUPS: {
    heading: string;
    hint: string;
    title: ClientGuidanceField;
    body: ClientGuidanceField;
  }[] = [
    {
      heading: 'The group',
      hint: 'The heading of the collapsed group and the paragraph at its top.',
      title: 'title',
      body: 'intro',
    },
    {
      heading: 'Refresh off by default',
      hint: 'Apps marked "off": they refresh only after the member turns it on.',
      title: 'refreshOffTitle',
      body: 'refreshOffBody',
    },
    {
      heading: 'Update by hand only',
      hint: 'Apps marked "never": they never refresh by themselves.',
      title: 'manualOnlyTitle',
      body: 'manualOnlyBody',
    },
    {
      heading: 'Not checked',
      hint: 'Apps with no verified refresh behaviour.',
      title: 'unverifiedTitle',
      body: 'unverifiedBody',
    },
  ];

  const blank = (): Record<ClientGuidanceField, string> =>
    Object.fromEntries(CLIENT_GUIDANCE_FIELDS.map((f) => [f, ''])) as Record<
      ClientGuidanceField,
      string
    >;
  let draft = $state(blank());
  // Plain (not $state): a $state object would be proxied, so the identity
  // check below would never match and the effect would loop.
  let loadedFrom: unknown = null;
  // Load the saved values once per fetch (not on every keystroke).
  $effect(() => {
    const data = guidance.data;
    if (!data || data === loadedFrom) return;
    loadedFrom = data;
    const next = blank();
    for (const f of CLIENT_GUIDANCE_FIELDS) next[f] = data.guidance[f] ?? '';
    draft = next;
  });

  const save = createMutation(() => ({
    mutationFn: (values: Record<ClientGuidanceField, string>) =>
      apiClient.patch(
        '/api/v1/admin/client-guidance',
        { guidance: values },
        ClientGuidanceResponse,
      ),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.adminClientGuidance, data);
      toast.success('Wording saved');
    },
    onError: (err) =>
      toast.error('Could not save the wording', { description: apiErrorMessage(err) }),
  }));
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-lg">"Not recommended" wording</CardTitle>
    <p class="text-sm text-muted-foreground">
      Members are recommended only apps that refresh their subscription by themselves (Refresh: on).
      The others are listed in a collapsed "Not recommended" group on the set-up section, grouped by
      reason. Leave a field blank to show the built-in text (translated for members; the English is
      shown greyed). Text you enter is shown as written in every language.
    </p>
  </CardHeader>
  <CardContent>
    {#if guidance.isPending}
      <div class="space-y-3">
        <Skeleton class="h-5 w-48" />
        <Skeleton class="h-16 w-full" />
      </div>
    {:else if guidance.isError}
      <AdminListState error={guidance.error} onRetry={() => void guidance.refetch()} />
    {:else if guidance.data}
      {@const defaults = guidance.data.defaults}
      <form
        class="space-y-6"
        onsubmit={(e) => {
          e.preventDefault();
          save.mutate($state.snapshot(draft));
        }}
      >
        {#each GROUPS as g (g.title)}
          <fieldset class="space-y-2">
            <legend class="text-sm font-semibold">{g.heading}</legend>
            <p class="text-xs text-muted-foreground">{g.hint}</p>
            <div class="space-y-1">
              <Label for="guidance-{g.title}">Title</Label>
              <Input
                id="guidance-{g.title}"
                bind:value={draft[g.title]}
                placeholder={defaults[g.title]}
                maxlength={CLIENT_GUIDANCE_MAX}
              />
            </div>
            <div class="space-y-1">
              <Label for="guidance-{g.body}">Explanation</Label>
              <textarea
                id="guidance-{g.body}"
                bind:value={draft[g.body]}
                placeholder={defaults[g.body]}
                maxlength={CLIENT_GUIDANCE_MAX}
                rows={3}
                class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
              ></textarea>
            </div>
          </fieldset>
        {/each}
        <div class="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>
            {save.isPending ? 'Saving…' : 'Save wording'}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={save.isPending}
            onclick={() => {
              draft = blank();
              save.mutate(blank());
            }}
          >
            Use the built-in text
          </Button>
        </div>
      </form>
    {/if}
  </CardContent>
</Card>
