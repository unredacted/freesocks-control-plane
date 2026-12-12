<script lang="ts">
  import { formatDateTime } from '../../lib/i18n/format';
  import type { z } from 'zod';
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { AuditEntry } from '../../../shared/contracts/admin';
  import { redact } from './AdminAudit.svelte';

  interface Props {
    entry: z.infer<typeof AuditEntry>;
    /** The same event folded in from the rows below (newest shown): how often, since when. */
    repeat?: { count: number; firstAt: string } | null;
  }
  let { entry, repeat = null }: Props = $props();

  // Always two views available: redacted (default) and raw (toggle). The
  // Collapsible drives the raw view; the redacted view is always rendered
  // above it so admins see what the row is about without expanding.
  let payload = $derived(
    entry.payload === null || entry.payload === undefined ? null : entry.payload,
  );
  let open = $state(false);
</script>

<Card class="min-w-0 gap-2 py-3 [overflow-wrap:anywhere]">
  <CardHeader class="min-w-0 grid-cols-1">
    <CardTitle class="text-sm font-mono">{entry.action}</CardTitle>
  </CardHeader>
  <CardContent class="min-w-0 text-xs space-y-1">
    <div>
      Actor: <strong>{entry.actorType}</strong>
      {entry.actorId ?? ''}
    </div>
    <div>
      Target: {entry.targetType ?? '-'}
      {entry.targetId ?? ''}
    </div>
    <div class="text-muted-foreground">
      {formatDateTime(entry.createdAt)} · request {entry.requestId ?? '-'}
    </div>
    {#if repeat}
      <div class="text-muted-foreground">
        The same event {repeat.count} times in a row, the first at {formatDateTime(repeat.firstAt)}.
      </div>
    {/if}
    {#if payload !== null}
      <div class="mt-2">
        <pre
          class="text-xs whitespace-pre-wrap bg-muted px-2 py-1 rounded overflow-x-auto">{JSON.stringify(
            redact(payload),
            null,
            2,
          )}</pre>
        <Collapsible.Root bind:open class="mt-1">
          <Collapsible.Trigger
            class="text-xs text-primary underline hover:no-underline cursor-pointer"
          >
            {open ? 'Hide raw payload' : 'Show raw payload (may contain PII)'}
          </Collapsible.Trigger>
          {#if open}
            <Collapsible.Content>
              <pre
                class="text-xs whitespace-pre-wrap bg-amber-500/5 border border-amber-500/30 px-2 py-1 rounded overflow-x-auto mt-1">{JSON.stringify(
                  payload,
                  null,
                  2,
                )}</pre>
            </Collapsible.Content>
          {/if}
        </Collapsible.Root>
      </div>
    {/if}
  </CardContent>
</Card>
