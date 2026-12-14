import type { OpView, PortChangeView } from '@shared/contracts/servers';
import { opWords, portChangeWords } from './words';
import { transportIssue } from './transportEdit';

export interface ProfileResult {
  label: 'Submitted' | 'Applying' | 'Verified' | 'Failed' | 'Outcome unknown';
  message: string;
  opId?: string;
  // A confirmed refusal permits a fresh preview. Missing replies and manual
  // recovery are not evidence that the write failed.
  refused?: boolean;
}

export function profileResult(op: OpView): ProfileResult {
  const message = opWords(op).sentence;
  switch (op.state) {
    case 'working':
      return { label: 'Submitted', message, opId: op.id };
    case 'waiting_for_nodes':
      return { label: 'Applying', message, opId: op.id };
    case 'done':
      return {
        label: 'Verified',
        message: 'The backend confirmed the profile change. Check member delivery separately.',
      };
    case 'refused':
      return { label: 'Failed', message, refused: true };
    case 'outcome_unknown':
      return { label: 'Outcome unknown', message, opId: op.id };
    case 'recovered':
      return {
        label: 'Outcome unknown',
        message:
          'The operation was settled by hand. Check the profile before making another change.',
      };
  }
}

export function portResult(change: PortChangeView): ProfileResult {
  const message = portChangeWords(change).sentence;
  if (change.op?.state === 'outcome_unknown') return profileResult(change.op);
  if (change.code === 'servers.op_uncertain' || change.state === 'recovered')
    return { label: 'Outcome unknown', message };
  if (change.state === 'refused' || change.state === 'cancelled')
    return { label: 'Failed', message, refused: true };
  if (change.state === 'waiting')
    return { label: 'Submitted', message: 'Staged for firewall checks. ' + message };
  if (change.op) return profileResult(change.op);
  return { label: change.state === 'applied' ? 'Verified' : 'Applying', message };
}

export function writeFailure(e: unknown): ProfileResult {
  const issue = transportIssue(e, true);
  return {
    label: issue.uncertain ? 'Outcome unknown' : 'Failed',
    message: issue.message,
    refused: !issue.uncertain,
  };
}
