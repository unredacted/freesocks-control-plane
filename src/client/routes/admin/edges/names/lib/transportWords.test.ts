/**
 * A transport's names on a node's page: one next step at a time, a status
 * line that counts what this node's members get, the reason a suggestion is
 * worth adding, and the "Needs you" lines. No codes, no em-dashes.
 */
import { describe, expect, test } from 'vitest';
import type {
  SniCandidateRow,
  SniTransport,
  SniTransportsView,
} from '../../../../../../shared/contracts/sni';
import {
  STEP_BUTTON,
  addedWords,
  autoTestWords,
  lookedWords,
  managedWords,
  namesNeedsYou,
  namesStatus,
  namesStep,
  nodeLineWords,
  provenWords,
  reachesNobody,
  testNameChoice,
  sendPlanWords,
  sendReachWords,
  sentWords,
  stepWords,
  suggestionReason,
  type NamesStep,
} from './transportWords';

const NODE = 'n-1';
const on: SniTransportsView['switches'] = {
  names: true,
  findNames: true,
  backendChanges: true,
  backendSetUp: true,
  autoTest: 'off',
};
const counts = {
  inUse: 4,
  waitingTest: 0,
  toSend: 0,
  idle: 0,
  checking: 0,
  failing: 0,
  off: 0,
};

function transport(o: Partial<SniTransport> = {}, c: Partial<typeof counts> = {}): SniTransport {
  return {
    transportUuid: 't-1',
    tag: 'VLESS_REALITY',
    profileUuid: 'p-1',
    profileName: 'Main',
    port: 443,
    coverSite: 'site.example:443',
    listed: 4,
    profileNodes: [{ nodeUuid: NODE, name: 'node-one' }],
    list: {
      slug: 'vless-reality',
      label: 'VLESS_REALITY names',
      enabled: true,
      bindingId: 'b-1',
      counts: { ...counts, ...c },
      suggestions: 0,
    },
    send: { rolloutId: 'r-1', generation: 2, phase: 'panel_confirmed', witness: null },
    nodes: [
      {
        relaySlug: 'node-one',
        nodeUuid: NODE,
        nodeName: 'node-one',
        serving: true,
        inUse: 4,
        waitingTest: 0,
        pending: [],
        testable: [{ edgeId: 'e-1', name: 'edge-a' }],
        autoTest: null,
      },
    ],
    sameCoverSite: [],
    ...o,
  };
}

const kind = (s: NamesStep) => s.kind;

describe('the next step', () => {
  test('follows the way to members, one step at a time', () => {
    expect(kind(namesStep(transport(), { ...on, names: false }, NODE))).toBe('names_off');
    expect(kind(namesStep(transport({ list: null }), on, NODE))).toBe('manage');
    const off = transport();
    off.list!.enabled = false;
    expect(kind(namesStep(off, on, NODE))).toBe('list_off');
    expect(
      kind(
        namesStep(
          transport(
            { send: { rolloutId: 'r', generation: 3, phase: 'writing', witness: null } },
            { toSend: 2 },
          ),
          on,
          NODE,
        ),
      ),
    ).toBe('sending');
    expect(kind(namesStep(transport({}, { toSend: 2 }), on, NODE))).toBe('send');
    expect(
      kind(
        namesStep(
          transport(
            { send: { rolloutId: 'r', generation: 3, phase: 'failed', witness: null } },
            { toSend: 2 },
          ),
          on,
          NODE,
        ),
      ),
    ).toBe('send_again');
    const suggested = transport();
    suggested.list!.suggestions = 11;
    expect(namesStep(suggested, on, NODE)).toEqual({ kind: 'add_suggestions', count: 11 });
    expect(namesStep(transport({}, { checking: 3 }), on, NODE)).toEqual({
      kind: 'checking',
      count: 3,
    });
    expect(kind(namesStep(transport(), on, NODE))).toBe('done');
  });

  test('a port or a node with no fronted address never reads "in use"', () => {
    // A node with no protected address of its own, on its page.
    expect(namesStep(transport(), on, 'n-unprotected')).toEqual({
      kind: 'unprotected',
      here: true,
    });
    expect(namesStatus(transport(), 'n-unprotected')).toEqual({
      dot: 'grey',
      text: '4 SNIs on this transport',
    });
    // A port nobody protects, on the SNI list's page.
    const bare = transport({ nodes: [] }, { inUse: 0, idle: 4 });
    expect(namesStep(bare, on, null)).toEqual({ kind: 'unprotected', here: false });
    expect(namesStatus(bare, null).text).toBe('4 SNIs on this transport');
    expect(stepWords({ kind: 'unprotected', here: false }, bare)).toMatch(
      /^No node here is fronted/,
    );
  });

  test('a step that feeds a port with no fronted node says no member would get the SNIs', () => {
    const bare = transport({ nodes: [] }, { inUse: 0, toSend: 6 });
    expect(reachesNobody(bare)).toBe(true);
    expect(reachesNobody(transport())).toBe(false);
    // The send is still the step (an operator may front a node next), but it says what it reaches.
    expect(kind(namesStep(bare, on, NODE))).toBe('send');
    expect(stepWords({ kind: 'send' }, bare)).toBe(
      '6 checked SNIs are not on the node yet. No node here is fronted, so no member would get them. A send only restarts Xray.',
    );
    expect(stepWords({ kind: 'send_again' }, bare)).toMatch(/no member would get them\.$/);
    expect(stepWords({ kind: 'add_suggestions', count: 3 }, bare)).toBe(
      'FCP found 3 more SNIs the cover site serves. No node here is fronted, so no member would get them.',
    );
    // A fronted node that is out of service (its origin disabled, its listener
    // not deployed or switched off) hands SNIs to nobody either, and it says which.
    const down = transport({}, { inUse: 0, toSend: 6 });
    down.nodes[0]!.serving = false;
    expect(reachesNobody(down)).toBe(true);
    expect(stepWords({ kind: 'send' }, down)).toBe(
      '6 checked SNIs are not on the node yet. No fronted node here is in service, so no member would get them. A send only restarts Xray.',
    );
    // One node in service is enough for a send to reach members.
    down.nodes.push({ ...down.nodes[0]!, relaySlug: 'node-two', serving: true });
    expect(reachesNobody(down)).toBe(false);
    // With a fronted node behind the port the same steps promise nothing less.
    const fronted = transport({}, { toSend: 6 });
    expect(stepWords({ kind: 'send' }, fronted)).toBe('6 checked SNIs are not on the node yet.');
    expect(stepWords({ kind: 'add_suggestions', count: 3 }, fronted)).toBe(
      'FCP found 3 more SNIs the cover site serves.',
    );
  });

  test('a send comes before a test: one test afterwards proves all of it', () => {
    const t = transport({}, { toSend: 1, waitingTest: 2 });
    t.nodes[0]!.waitingTest = 2;
    expect(kind(namesStep(t, on, NODE))).toBe('send');
  });

  test('a test is offered on the node that lacks the names, through a proven address', () => {
    const t = transport({}, { waitingTest: 2 });
    t.nodes[0]!.waitingTest = 2;
    expect(kind(namesStep(t, on, NODE))).toBe('test');
    // Another node's page: nothing to test there.
    expect(kind(namesStep(t, on, 'n-2'))).toBe('unprotected');
    // An SNI list's page (every node at once): the test is per node, below.
    expect(namesStep(t, on, null)).toEqual({ kind: 'test_nodes', nodes: 1 });
    t.nodes[0]!.testable = [];
    expect(kind(namesStep(t, on, NODE))).toBe('test_needs_address');
  });

  test('a send held back by a switch says which one', () => {
    expect(namesStep(transport({}, { toSend: 1 }), { ...on, backendChanges: false }, NODE)).toEqual(
      { kind: 'send_blocked', why: 'backend_changes_off' },
    );
    expect(namesStep(transport({}, { toSend: 1 }), { ...on, backendSetUp: false }, NODE)).toEqual({
      kind: 'send_blocked',
      why: 'not_set_up',
    });
  });

  test('every step has words, and only steps that act have a button', () => {
    const t = transport();
    const steps: NamesStep[] = [
      { kind: 'names_off' },
      { kind: 'manage' },
      { kind: 'list_off' },
      { kind: 'sending' },
      { kind: 'send' },
      { kind: 'send_again' },
      { kind: 'send_blocked', why: 'backend_changes_off' },
      { kind: 'send_blocked', why: 'not_set_up' },
      { kind: 'test', node: t.nodes[0]! },
      { kind: 'test_needs_address', node: t.nodes[0]! },
      { kind: 'test_nodes', nodes: 2 },
      { kind: 'unprotected', here: true },
      { kind: 'unprotected', here: false },
      { kind: 'add_suggestions', count: 2 },
      { kind: 'checking', count: 2 },
      { kind: 'done' },
    ];
    for (const s of steps) {
      const w = stepWords(s, t);
      expect(w.length).toBeGreaterThan(10);
      expect(w).not.toMatch(/—|edge\.sni|q_|family|target|transport/i);
    }
    expect(Object.keys(STEP_BUTTON).sort()).toEqual(
      ['add_suggestions', 'manage', 'send', 'send_again', 'test'].sort(),
    );
  });
});

describe('a list with a site per SNI on a transport whose router is off', () => {
  const waits = () => {
    const t = transport({}, { toSend: 3 });
    t.list!.needsRouter = true;
    return t;
  };

  test('the step is the router, never a send FCP would refuse', () => {
    const step = namesStep(waits(), on, NODE);
    expect(step.kind).toBe('needs_router');
    expect(STEP_BUTTON[step.kind]).toBeUndefined();
    expect(stepWords(step, waits())).toBe(
      '3 checked SNIs wait for this transport’s router. This list sends each SNI to its own site, so nothing more is sent here until the router is on. Members keep the SNIs they have.',
    );
    // Whatever the switches say: the refusal comes first.
    expect(namesStep(waits(), { ...on, backendChanges: false }, NODE).kind).toBe('needs_router');
    // Nothing to send: the router is not in the way of anything.
    const idle = transport();
    idle.list!.needsRouter = true;
    expect(namesStep(idle, on, NODE).kind).toBe('done');
  });

  test('the status line and Action needed say what the SNIs wait for', () => {
    expect(namesStatus(waits(), NODE).text).toBe('4 SNIs in use · 3 waiting for the router');
    expect(namesNeedsYou({ switches: on, transports: [waits()] })).toEqual([
      {
        transport: 'VLESS REALITY',
        binding: 'b-1',
        generation: 2,
        key: 'names-router:t-1',
        text: 'VLESS REALITY: 3 checked SNIs wait for its router. Turn the router on from the SNI list.',
        family: 'vless-reality',
      },
    ]);
  });
});

describe('the status line', () => {
  test("counts this node's members, then what waits", () => {
    const t = transport({}, { checking: 2, failing: 1 });
    t.list!.suggestions = 11;
    t.nodes[0]!.inUse = 3;
    expect(namesStatus(t, NODE)).toEqual({
      dot: 'amber',
      text: '3 SNIs in use · 2 being checked · 1 failing · 11 suggestions',
    });
    expect(namesStatus(transport(), NODE)).toEqual({ dot: 'green', text: '4 SNIs in use' });
    expect(namesStatus(transport({ list: null }), NODE).text).toBe('4 SNIs set by hand');
    expect(namesStatus(transport({ list: null, listed: 1 }), NODE).text).toBe('1 SNI set by hand');
  });
});

describe('a suggestion in one line', () => {
  const base: SniCandidateRow = {
    id: 'c',
    name: 'img.site.example',
    site: 'site.example',
    sources: ['cert'],
    rank: 1234,
    state: 'new',
    inFamily: null,
    check: {
      at: '2026-10-27T00:00:00.000Z',
      code: null,
      tlsVersion: 'TLSv1.3',
      alpn: 'h2',
      answers: { v4: 1, v6: 0, onNetwork: 'all' },
      shown: ['192.0.2.1'],
      dialled: '192.0.2.1',
      port: 443,
    },
    extra: null,
    passes: 1,
    baseScore: 20,
    score: 40,
    parts: null,
    listed: true,
    timing: null,
    own: null,
    ooni: null,
    countries: [],
    onLists: [],
    firstSeenAt: '2026-10-27T00:00:00.000Z',
  };
  test('what is known, never the score', () => {
    expect(suggestionReason(base)).toBe("A popular site, on the cover site's certificate.");
    expect(
      suggestionReason({
        ...base,
        rank: null,
        sources: ['pasted'],
        timing: {
          at: base.firstSeenAt,
          place: 'US/Example City',
          endpoint: '192.0.2.1',
          port: 443,
          connectMs: 13,
          tlsMs: null,
          probes: 2,
        },
        countries: [
          { cc: 'IR', at: base.firstSeenAt, reading: 'ok', vantages: 2, networks: 2, singled: 0 },
        ],
      }),
    ).toBe('13 ms from the node, works in IR.');
    expect(suggestionReason({ ...base, rank: null, sources: ['pasted'] })).toBe(
      'The cover site serves it.',
    );
  });
});

describe('Action needed', () => {
  test('a send held back, a test to make, suggestions, and names the cover site dropped', () => {
    const t = transport({}, { toSend: 2, failing: 1 });
    t.list!.suggestions = 5;
    const view: SniTransportsView = {
      switches: { ...on, backendChanges: false },
      transports: [t, transport({ transportUuid: 't-2', list: null })],
    };
    expect(namesNeedsYou(view).map((r) => r.text)).toEqual([
      'VLESS REALITY: 2 checked SNIs cannot reach the nodes: changes to the backend are off.',
      'VLESS REALITY: 5 suggested SNIs to add.',
      'VLESS REALITY: 1 SNI no longer served by the cover site.',
    ]);
    const waiting = transport({}, { waitingTest: 1 });
    waiting.nodes[0]!.waitingTest = 1;
    expect(namesNeedsYou({ switches: on, transports: [waiting] })).toEqual([
      {
        binding: 'b-1',
        generation: 2,
        key: 'names-test:t-1:node-one',
        transport: 'VLESS REALITY',
        text: 'VLESS REALITY on node-one: 1 SNI waits for a test.',
        nodeUuid: NODE,
      },
    ]);
    expect(namesNeedsYou({ switches: { ...on, names: false }, transports: [t] })).toEqual([]);
  });

  test('an item about a port with no fronted node says no member would get the SNIs', () => {
    const bare = transport({ nodes: [] }, { inUse: 0, toSend: 6 });
    bare.list!.suggestions = 4;
    expect(namesNeedsYou({ switches: on, transports: [bare] }).map((r) => r.text)).toEqual([
      'VLESS REALITY: 6 checked SNIs to send to the node. No node here is fronted, so no member would get them.',
      'VLESS REALITY: 4 suggested SNIs to add. No node here is fronted, so no member would get them.',
    ]);
    // Held back by a switch as well: both are said.
    expect(
      namesNeedsYou({ switches: { ...on, backendChanges: false }, transports: [bare] })[0]!.text,
    ).toBe(
      'VLESS REALITY: 6 checked SNIs cannot reach the nodes: changes to the backend are off. No node here is fronted, so no member would get them.',
    );
    // It still leads to a node of the profile, so the operator can front one.
    expect(namesNeedsYou({ switches: on, transports: [bare] })[0]!.nodeUuid).toBe(NODE);
  });

  test('steps that reach no member wait for later; failing SNIs never do', () => {
    const bare = transport({ nodes: [] }, { inUse: 0, toSend: 6, failing: 2 });
    bare.list!.suggestions = 4;
    const later = (v: SniTransportsView) =>
      namesNeedsYou(v).map((r) => [r.key.slice(0, r.key.indexOf(':')), r.later ?? false]);
    expect(later({ switches: on, transports: [bare] })).toEqual([
      ['names-send', true],
      ['names-suggest', true],
      ['names-failing', false],
    ]);
    // Held back by a switch: still nothing a member would get.
    expect(later({ switches: { ...on, backendChanges: false }, transports: [bare] })[0]).toEqual([
      'names-blocked',
      true,
    ]);
    // A fronted node out of service hands them to nobody either.
    const idle = transport({}, { toSend: 1 });
    idle.nodes[0]!.serving = false;
    expect(later({ switches: on, transports: [idle] })).toEqual([['names-send', true]]);
    // Once a node behind the port serves members, the same steps are Action needed again.
    const fronted = transport({}, { toSend: 6, failing: 2 });
    fronted.list!.suggestions = 4;
    expect(later({ switches: on, transports: [fronted] })).toEqual([
      ['names-send', false],
      ['names-suggest', false],
      ['names-failing', false],
    ]);
  });

  test('a test on a node out of service waits for later, one in service does not', () => {
    const t = transport({}, { waitingTest: 2 });
    t.nodes = [
      { ...t.nodes[0]!, waitingTest: 1 },
      {
        ...t.nodes[0]!,
        relaySlug: 'node-two',
        nodeName: 'node-two',
        serving: false,
        waitingTest: 1,
      },
    ];
    expect(namesNeedsYou({ switches: on, transports: [t] })).toMatchObject([
      {
        binding: 'b-1',
        generation: 2,
        key: 'names-test:t-1:node-one',
        text: 'VLESS REALITY on node-one: 1 SNI waits for a test.',
      },
      {
        key: 'names-test:t-1:node-two',
        text: 'VLESS REALITY on node-two: 1 SNI waits for a test. This node is not in service, so no member would get them.',
        later: true,
      },
    ]);
    expect(namesNeedsYou({ switches: on, transports: [t] })[0]!.later).toBeUndefined();
  });
});

describe('what each action did, in words', () => {
  const lines = (n: number, verdict: 'added' | 'in_other_family') =>
    Array.from({ length: n }, (_, i) => ({
      input: `n${i}.example`,
      name: `n${i}.example`,
      verdict,
    }));
  test('managing, adding, sending, testing and looking for more', () => {
    expect(
      managedWords({
        dryRun: false,
        family: 'f',
        created: true,
        bindingId: 'b',
        imported: { added: 2, lines: [...lines(2, 'added'), ...lines(1, 'in_other_family')] },
        placeSet: false,
        cert: {
          ok: true,
          listed: 6,
          added: 4,
          known: 0,
          ignored: 0,
          inFamily: 2,
          invalid: 0,
          capped: 0,
        },
      }),
    ).toBe(
      "FCP manages these SNIs now. 2 SNIs taken in, each checked against the cover site first. Left out: 1 in another list. The cover site's certificate lists 6 hostnames. New ones show up as suggestions once checked.",
    );
    // Taking an existing list back: its names are already in it, never "left out".
    expect(
      managedWords({
        dryRun: false,
        family: 'f',
        created: false,
        bindingId: 'b',
        imported: {
          added: 0,
          lines: lines(9, 'added').map((l) => ({ ...l, verdict: 'duplicate' as const })),
        },
        placeSet: false,
        cert: null,
      }),
    ).toBe('FCP manages these SNIs now. 9 SNIs were already in the list.');
    expect(addedWords({ added: 3, lines: lines(3, 'added') })).toBe(
      '3 SNIs added. Each is checked against the cover site, then goes to the node with the next send.',
    );
    // A list no port uses has no send to promise.
    expect(addedWords({ added: 1, lines: lines(1, 'added') }, false)).toBe(
      '1 SNI added. Each is checked against the cover site first.',
    );
    // Each reason a line was left out, with its count: a typo is never "already listed".
    expect(
      addedWords({
        added: 0,
        lines: [
          { input: 'not a name', name: null, verdict: 'invalid' },
          { input: 'a.example', name: 'a.example', verdict: 'duplicate' },
        ],
      }),
    ).toBe(
      '0 SNIs added. Each is checked against the cover site, then goes to the node with the next send. Left out: 1 already listed, 1 not a hostname.',
    );
    const plan = {
      backendServerId: 's',
      profileUuid: 'p',
      inboundTag: 'VLESS_REALITY',
      generation: 2,
      names: ['a.example', 'b.example'],
      added: ['b.example'],
      removed: [],
      witness: 'b.example',
      overflow: 0,
      changed: true,
    };
    const two = transport({
      profileNodes: [
        { nodeUuid: 'a', name: 'a' },
        { nodeUuid: 'b', name: 'b' },
      ],
    });
    expect(sendPlanWords(plan, two)).toEqual([
      '1 SNI will be added.',
      'Every node on the profile Main (2 nodes) restarts Xray once. People connected there reconnect within a few seconds.',
      'Members get the new SNIs once a test on the node passes. One test proves all of them.',
    ]);
    expect(sendPlanWords({ ...plan, changed: false }, two)).toEqual([
      'The backend already lists exactly these SNIs. Nothing to send.',
    ]);
    // A fronted node behind the port: nothing to warn about.
    expect(sendReachWords(plan, two)).toBeNull();
    expect(sentWords(true, two)).toBe('Sent. Once the backend has the SNIs, test one on the node.');
    // No node behind the port is fronted: the nodes restart and no member gets the SNIs.
    const bare = { ...two, nodes: [] };
    expect(sendPlanWords(plan, bare)).toEqual([
      '1 SNI will be added.',
      'Every node on the profile Main (2 nodes) restarts Xray once. People connected there reconnect within a few seconds.',
    ]);
    expect(sendReachWords(plan, bare)).toBe(
      'All 2 nodes restart and no member gets these SNIs. No node here is fronted, and SNIs reach members only through fronted addresses.',
    );
    expect(sendReachWords(plan, transport({ nodes: [] }))).toBe(
      'The node restarts and no member gets these SNIs. No node here is fronted, and SNIs reach members only through fronted addresses.',
    );
    expect(sendReachWords({ ...plan, added: [], removed: ['a.example'] }, bare)).toBe(
      'All 2 nodes restart and nothing changes for members. No node here is fronted, and SNIs reach members only through fronted addresses.',
    );
    // Fronted, but no fronted node is in service: the same warning, with that reason.
    const down = { ...two, nodes: two.nodes.map((n) => ({ ...n, serving: false })) };
    expect(sendReachWords(plan, down)).toBe(
      'All 2 nodes restart and no member gets these SNIs. No fronted node here is in service, and SNIs reach members only through fronted addresses.',
    );
    expect(sendPlanWords(plan, down)).toHaveLength(2);
    expect(sentWords(true, down)).toBe(
      'Sent. No member gets these SNIs until a fronted node on this transport is in service.',
    );
    // Nothing to send: nothing restarts, so nothing to warn about.
    expect(sendReachWords({ ...plan, changed: false }, bare)).toBeNull();
    expect(sentWords(true, bare)).toBe(
      'Sent. No member gets these SNIs until a node on this transport is fronted.',
    );
    expect(sentWords(false, bare)).toBe('The backend already had exactly these SNIs.');
    // A name an address members hold presents is kept, and the sheet says why.
    expect(sendPlanWords({ ...plan, held: ['a.example'] }, two)[1]).toBe(
      '1 SNI the list no longer gives stays, because an address members hold still presents it. Point that address at another SNI to remove it.',
    );
    expect(provenWords(6, 'node-one')).toBe('6 SNIs are now given to members on node-one.');
    expect(provenWords(0, 'node-one')).toBe('Recorded. node-one had nothing new to hand out.');
    expect(
      lookedWords(
        { ok: true, listed: 6, added: 1, known: 5, ignored: 0, inFamily: 0, invalid: 0, capped: 0 },
        { queued: 1 },
      ),
    ).toBe(
      "The cover site's certificate lists 6 hostnames, 1 new. Certificate logs are being read too. New ones show up as suggestions once checked.",
    );
  });
});

describe('which name a test presents', () => {
  test("the send's witness while it waits there, else a name still waiting there", () => {
    expect(
      testNameChoice({ witness: 'w.example' }, { pending: ['a.example', 'w.example'] }),
    ).toEqual({
      kind: 'witness',
    });
    // Proven already (no longer waiting), or no witness: one of the names still waiting.
    expect(testNameChoice({ witness: 'w.example' }, { pending: ['a.example'] })).toEqual({
      kind: 'pick',
      names: ['a.example'],
    });
    expect(testNameChoice({ witness: null }, { pending: ['a.example', 'b.example'] })).toEqual({
      kind: 'pick',
      names: ['a.example', 'b.example'],
    });
  });
});

describe('a node on the list page', () => {
  test('what its members get, and a test it waits for', () => {
    const n = transport().nodes[0]!;
    expect(nodeLineWords(n)).toEqual({ dot: 'green', text: '4 SNIs in use' });
    expect(nodeLineWords({ ...n, waitingTest: 2 })).toEqual({
      dot: 'amber',
      text: '4 SNIs in use · 2 waiting for a test',
    });
    expect(nodeLineWords({ ...n, waitingTest: 1, testable: [] }).text).toBe(
      '4 SNIs in use · 1 waiting for a test: try one of its addresses first',
    );
  });
});

describe("FCP's own test of a send", () => {
  const waiting = (autoTest: SniTransport['nodes'][number]['autoTest'], testable = true) =>
    transport({
      nodes: [
        {
          relaySlug: 'node-one',
          nodeUuid: NODE,
          nodeName: 'node-one',
          serving: true,
          inUse: 4,
          waitingTest: 2,
          pending: ['new-1.example', 'new-2.example'],
          testable: testable ? [{ edgeId: 'e-1', name: 'edge-a' }] : [],
          autoTest,
        },
      ],
    });
  const test1 = (o: Partial<NonNullable<SniTransport['nodes'][number]['autoTest']>>) => ({
    state: 'failed' as const,
    at: '2026-10-31T10:00:00.000Z',
    sni: 'new-1.example',
    failures: 1,
    verdict: 'address_failed' as const,
    code: null,
    engines: [
      { engine: 'sing-box' as const, code: 'reality_refused' },
      { engine: 'xray' as const, code: 'reality_refused' },
      { engine: 'mihomo' as const, code: 'ok' },
    ],
    retryAt: null,
    ...o,
  });
  const stepOf = (t: SniTransport) => namesStep(t, on, NODE);

  test('switch off: no line, and "Test one name" stays the button', () => {
    const t = waiting(null);
    expect(stepOf(t).kind).toBe('test');
    expect(STEP_BUTTON.test).toBe('Test one SNI');
    expect(autoTestWords(stepOf(t), 'off')).toBeNull();
  });

  test('on: what the newest test found, in words, never a code', () => {
    const s = (a: Parameters<typeof test1>[0]) => autoTestWords(stepOf(waiting(test1(a))), 'ready');
    expect(autoTestWords(stepOf(waiting(null)), 'ready')).toBe(
      'FCP tests one SNI here by itself within a few minutes. You can test one now.',
    );
    expect(s({ state: 'testing', verdict: null, engines: [] })).toBe(
      'FCP is testing new-1.example on this node now with its own clients.',
    );
    expect(s({})).toBe(
      "FCP's test did not pass: the node did not accept new-1.example (sing-box: Refused by REALITY; Xray: Refused by REALITY). Nothing changed for members. It tries again in about 10 minutes. You can test one now.",
    );
    expect(s({ verdict: 'egress_mismatch' })).toMatch(/came out of another node/);
    expect(s({ state: 'could_not_check', verdict: null, code: 'unavailable', engines: [] })).toBe(
      'FCP could not test an SNI here: check client not answering. It tries again in about 10 minutes. You can test one now.',
    );
    expect(s({ state: 'could_not_check', verdict: null, code: 'lapsed', engines: [] })).toMatch(
      /the test did not finish/,
    );
    expect(s({ state: 'voided', code: 'edge.sni.binding_changed' })).toMatch(
      /set its last test aside: the address changed while it ran/,
    );
    expect(s({ state: 'stopped', failures: 4 })).toBe(
      "FCP's test did not pass 4 times, so it stopped trying for this send. Test one SNI yourself, or have FCP test again.",
    );
    // FCP tries again by itself (edge.sni.autoTest.retryAfterHours): the line says when.
    const now = Date.parse('2026-10-31T10:00:00.000Z');
    const later = (h: number) => new Date(now + h * 3_600_000).toISOString();
    const r = (retryAt: string) =>
      autoTestWords(
        stepOf(waiting(test1({ state: 'stopped', failures: 4, retryAt }))),
        'ready',
        now,
      );
    expect(r(later(6))).toBe(
      "FCP's test did not pass 4 times, so it stopped for now. It tries again by itself in about 6 h. Test one SNI yourself, or have FCP test again now.",
    );
    expect(r(later(0.5))).toMatch(/tries again by itself within the hour\./);
    expect(r(later(-1))).toMatch(/tries again by itself shortly\./);
    for (const line of [
      s({}),
      s({ state: 'stopped' }),
      s({ state: 'voided', code: 'x' }),
      r(later(6)),
    ])
      expect(line).not.toMatch(/\u2014|address_failed|reality_refused/);
  });

  test('on, but the service is not there or not answering', () => {
    expect(autoTestWords(stepOf(waiting(null)), 'not_configured')).toMatch(/not set up here/);
    expect(autoTestWords(stepOf(waiting(null)), 'unhealthy')).toMatch(/not answering/);
    // A test already running is still said.
    expect(autoTestWords(stepOf(waiting(test1({ state: 'testing' }))), 'unhealthy')).toMatch(
      /is testing/,
    );
  });

  test('no address that works: FCP waits for one too', () => {
    const t = waiting(null, false);
    expect(stepOf(t).kind).toBe('test_needs_address');
    expect(autoTestWords(stepOf(t), 'ready')).toMatch(/only through an address that already works/);
  });

  test('the node line and Action needed say when FCP is testing', () => {
    const t = waiting(test1({ state: 'testing' }));
    expect(nodeLineWords(t.nodes[0]!).text).toBe(
      '4 SNIs in use · 2 waiting for a test · FCP is testing one now',
    );
    expect(nodeLineWords(waiting(test1({ state: 'stopped' })).nodes[0]!).text).toMatch(
      /FCP stopped testing: test one yourself$/,
    );
    const now = Date.parse('2026-10-31T10:00:00.000Z');
    const retryAt = new Date(now + 6 * 3_600_000 + 60_000).toISOString();
    expect(nodeLineWords(waiting(test1({ state: 'stopped', retryAt })).nodes[0]!, now).text).toBe(
      '4 SNIs in use · 2 waiting for a test · FCP stopped testing: tries again in about 6 h',
    );
    const lines = namesNeedsYou({ switches: { ...on, autoTest: 'ready' }, transports: [t] });
    expect(lines.find((l) => l.key.startsWith('names-test'))?.text).toBe(
      'VLESS REALITY on node-one: 2 SNIs wait for a test. FCP is testing one now.',
    );
  });
});
