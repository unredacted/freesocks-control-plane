import { expect, test, vi } from 'vitest';
import { OpView, PortChangeView } from '@shared/contracts/servers';
import { ApiCallError } from '@client/lib/api';
import { portResult, profileResult, writeFailure } from './profileChange';

vi.mock('svelte-sonner', () => ({ toast: {} }));
vi.mock('@client/lib/serversApi', () => ({ invalidateServers: vi.fn() }));

const operation = (state: OpView['state']) =>
  OpView.parse({
    id: 'op',
    kind: 'profile',
    verb: 'update',
    label: 'Example',
    state,
    request: 'sent',
    panelState: 'seen',
    asyncEffect: 'pending',
    open: true,
    errorCode: null,
    createdAt: '',
    settledAt: null,
    recovered: state === 'recovered',
  });
const port = PortChangeView.parse({
  id: 'port',
  profileUuid: 'example',
  profileName: 'Shared',
  transportTag: 'one',
  fromPort: 443,
  toPort: 8443,
  state: 'waiting',
  code: null,
  op: null,
  nodes: [{ name: 'first', confirmedBy: 'role', state: 'waiting', confirmedAt: null }],
  createdAt: '',
  updatedAt: '',
});

test('only a verified operation reports success, only a refusal allows a new preview', () => {
  expect(profileResult(operation('working'))).toMatchObject({ label: 'Submitted', opId: 'op' });
  expect(profileResult(operation('waiting_for_nodes'))).toMatchObject({
    label: 'Applying',
    opId: 'op',
  });
  expect(profileResult(operation('done')).label).toBe('Verified');
  expect(profileResult(operation('refused'))).toMatchObject({ label: 'Failed', refused: true });
  expect(profileResult(operation('outcome_unknown'))).toMatchObject({
    label: 'Outcome unknown',
    opId: 'op',
  });
  expect(profileResult(operation('recovered')).label).toBe('Outcome unknown');
});

test('staging a port does not verify the change', () => {
  expect(portResult(port)).toMatchObject({
    label: 'Submitted',
    message: expect.stringContaining('firewall'),
  });
  expect(portResult({ ...port, state: 'applying' }).label).toBe('Applying');
  expect(portResult({ ...port, state: 'applied' }).label).toBe('Verified');
  expect(portResult({ ...port, state: 'recovered' }).label).toBe('Outcome unknown');
  expect(
    portResult({ ...port, state: 'applying', op: operation('outcome_unknown') }),
  ).toMatchObject({ label: 'Outcome unknown', opId: 'op' });
  expect(portResult({ ...port, state: 'cancelled' }).refused).toBe(true);
});

test.each([0, 500, 503])('a lost or unreadable reply (%i) never enables retry', (status) => {
  const result = writeFailure(
    new ApiCallError(status, { error: { code: 'client.parse_error', message: 'Raw response' } }),
  );
  expect(result).toMatchObject({ label: 'Outcome unknown', refused: false });
  expect(result.message).not.toContain('Raw response');
});
