import { describe, expect, test } from 'vitest';
import type { SniRouterStatus } from '../../../../../../shared/contracts/sni';
import {
  ROUTER_ACTION_WORDS,
  ROUTER_ERROR_WORDS,
  ROUTER_REVERT_WORDS,
  routerLine,
  routerNodeLine,
  routerSwitchLine,
} from './routerWords';

const status = (over: Partial<SniRouterStatus>): SniRouterStatus => ({
  enabled: true,
  state: 'off',
  nodes: [],
  ...over,
});

describe('router words', () => {
  test('one line per state, with its dot', () => {
    expect(routerLine(status({})).dot).toBe('grey');
    expect(routerLine(status({ state: 'converting', port: 10400, deadline: null })).text).toMatch(
      /^Router on port 10400, being proven on every node\. .*turns itself off\.$/,
    );
    expect(routerLine(status({ state: 'active', port: 10400 }))).toMatchObject({ dot: 'green' });
    const reverting = routerLine(
      status({ state: 'reverting', revertReason: 'node_not_back', drainUntil: null }),
    );
    expect(reverting.dot).toBe('amber');
    expect(reverting.text).toMatch(/A node did not come back/);
    expect(reverting.text).not.toMatch(/\s{2}/);
  });

  test('active and converting routers can omit the port', () => {
    for (const state of ['active', 'converting'] as const) {
      expect(routerLine(status({ state })).text).not.toMatch(/port|undefined/);
    }
  });

  test('a node line says what it proved and the fallback', () => {
    const n = {
      relaySlug: 'r',
      listenerKey: 'k',
      proven: 2,
      through: 3,
      failing: 1,
      retired: 0,
      fallback: 'ok',
    };
    expect(routerNodeLine(n)).toBe(
      '2 SNIs proven, 1 waiting for a test, 1 failing through the node. SNIs off the list reach the default site.',
    );
    expect(routerNodeLine({ ...n, fallback: null })).toMatch(/not checked yet\.$/);
    expect(routerNodeLine({ ...n, fallback: 'q_cert' })).toMatch(
      /do not reach the default site\.$/,
    );
  });

  test('no em-dash, no raw code, in any of it', () => {
    const all = [
      routerSwitchLine(true),
      routerSwitchLine(false),
      ...Object.values(ROUTER_ACTION_WORDS),
      ...Object.values(ROUTER_REVERT_WORDS),
      ...Object.values(ROUTER_ERROR_WORDS),
    ];
    for (const w of all) expect(w).not.toMatch(/—|_/);
  });
});
