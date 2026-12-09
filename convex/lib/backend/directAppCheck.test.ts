import { describe, expect, test } from 'vitest';
import {
  appCheckOf,
  directCheckEngines,
  handTestAllowed,
  judgeDirectAppCheck,
  type LinkAnswer,
} from './directAppCheck';
import type { EngineRun } from '../edges/clientCheck/verdict';

const NODE = '203.0.113.10';
const run = (
  engine: EngineRun['engine'],
  code: EngineRun['code'],
  egressIp: string | null = NODE,
) =>
  ({
    engine,
    ok: code === 'ok',
    code,
    egressIp: code === 'ok' ? egressIp : null,
    engineVersion: '1',
  }) satisfies EngineRun;
const link = (answer: LinkAnswer) => ({ sni: 'a.example', answer });
const judgeOf = (links: ReturnType<typeof link>[], refusals: EngineRun['engine'][] = []) =>
  judgeDirectAppCheck({ links, expectedEgress: [NODE], expectedRefusals: refusals });

describe('judgeDirectAppCheck', () => {
  test('every engine through every name, out of the node: passed', () => {
    expect(
      judgeOf([
        link({ ok: true, runs: [run('xray', 'ok'), run('sing-box', 'ok')] }),
        link({ ok: true, runs: [run('xray', 'ok')] }),
      ]),
    ).toEqual({ state: 'passed', code: null });
  });

  test('a refusal the REALITY verdict predicts is excused; one it does not fails', () => {
    const runs = [run('xray', 'ok'), run('sing-box', 'reality_refused')];
    expect(judgeOf([link({ ok: true, runs })], ['sing-box'])).toEqual({
      state: 'passed',
      code: null,
    });
    expect(judgeOf([link({ ok: true, runs })])).toEqual({
      state: 'failed',
      code: 'reality_refused',
    });
  });

  test('nothing connects: failed with the first session code', () => {
    expect(
      judgeOf([link({ ok: true, runs: [run('xray', 'timeout'), run('sing-box', 'timeout')] })]),
    ).toEqual({ state: 'failed', code: 'timeout' });
  });

  test('came out somewhere else: egress_mismatch', () => {
    expect(judgeOf([link({ ok: true, runs: [run('xray', 'ok', '198.51.100.9')] })])).toEqual({
      state: 'failed',
      code: 'egress_mismatch',
    });
  });

  test('the check could not say: unchecked, never failed', () => {
    expect(judgeOf([])).toEqual({ state: 'unchecked', code: 'link_unavailable' });
    expect(judgeOf([link({ ok: false, code: 'busy' })])).toEqual({
      state: 'unchecked',
      code: 'busy',
    });
    expect(judgeOf([link({ ok: true, runs: [] })])).toEqual({
      state: 'unchecked',
      code: 'no_engine',
    });
    // A later name that ran out of time leaves the whole check unchecked.
    expect(
      judgeOf([
        link({ ok: true, runs: [run('xray', 'ok')] }),
        link({ ok: false, code: 'out_of_time' }),
      ]),
    ).toEqual({ state: 'unchecked', code: 'out_of_time' });
  });
});

describe('directCheckEngines', () => {
  test('the first name runs every engine the service holds, later ones the first only', () => {
    expect(directCheckEngines(0, ['sing-box', 'xray', 'mihomo'])).toEqual(['xray', 'sing-box']);
    expect(directCheckEngines(1, ['sing-box', 'xray'])).toEqual(['xray']);
    expect(directCheckEngines(1, ['sing-box'])).toEqual(['sing-box']);
    expect(directCheckEngines(0, ['mihomo'])).toEqual([]);
  });
});

describe('handTestAllowed', () => {
  test('the hand test stands in only where the check cannot say', () => {
    expect(handTestAllowed(null, false)).toEqual({ ok: true });
    expect(handTestAllowed({ state: 'failed' }, false)).toEqual({ ok: true });
    expect(handTestAllowed({ state: 'unchecked' }, true)).toEqual({ ok: true });
    expect(handTestAllowed({ state: 'passed' }, true)).toEqual({ ok: true });
    expect(handTestAllowed(null, true)).toEqual({ ok: false, code: 'servers.app_check_first' });
    expect(handTestAllowed({ state: 'running' }, true)).toEqual({
      ok: false,
      code: 'servers.app_check_running',
    });
    expect(handTestAllowed({ state: 'failed' }, true)).toEqual({
      ok: false,
      code: 'servers.app_check_failed',
    });
  });
});

describe('appCheckOf', () => {
  const check = { state: 'passed' as const, at: 1, machineRevision: 2, configRevision: 't:u' };
  test('applies only to the revisions the node serves now', () => {
    expect(appCheckOf({ appCheck: check, machineRevision: 2, configRevision: 't:u' })).toBe(check);
    expect(appCheckOf({ appCheck: check, machineRevision: 3, configRevision: 't:u' })).toBeNull();
    expect(appCheckOf({ appCheck: check, machineRevision: 2, configRevision: 't:v' })).toBeNull();
    expect(appCheckOf({ machineRevision: 2 })).toBeNull();
  });
});
