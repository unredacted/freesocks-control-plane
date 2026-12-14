import type { QueryClient } from '@tanstack/svelte-query';
import { toast } from 'svelte-sonner';
import type { OpView } from '@shared/contracts/servers';
import { invalidateServers } from '@client/lib/serversApi';
import { ApiCallError } from '@client/lib/api';
import { codeOf } from './run';
import { opTitle, opWords, serverErrorWords } from './words';

export type TransportIssue = { message: string; uncertain: boolean };

export function transportIssue(error: unknown, writing = false): TransportIssue {
  const code = codeOf(error);
  // A lost reply to a write isn't permission to send it again.
  const uncertain =
    code === 'servers.outcome_unknown' ||
    code === 'servers.op_uncertain' ||
    (writing && (!(error instanceof ApiCallError) || error.status === 0 || error.status >= 500));
  return {
    uncertain,
    message: uncertain
      ? code === 'servers.op_uncertain'
        ? 'An earlier change is still unresolved.'
        : 'We could not confirm whether the backend applied this change.'
      : serverErrorWords(code),
  };
}

/** Keep the draft open for refusals and uncertain writes. Only show safe, mapped errors. */
export async function saveTransportEdit(
  qc: QueryClient,
  write: () => Promise<OpView>,
): Promise<TransportIssue | null> {
  try {
    const op = await write();
    const { sentence, dot } = opWords(op);
    if (op.state === 'refused' || op.state === 'outcome_unknown') {
      return { message: sentence, uncertain: op.state === 'outcome_unknown' };
    }
    const line = `${opTitle(op)}: ${sentence}`;
    if (dot === 'green') toast.success(line);
    else toast.message(line);
    return null;
  } catch (error) {
    return transportIssue(error, true);
  } finally {
    invalidateServers(qc);
  }
}
