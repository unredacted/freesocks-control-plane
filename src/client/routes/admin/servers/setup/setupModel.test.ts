import { describe, expect, test } from 'vitest';
import {
  MEMBER_CARDS,
  doneWords,
  listCheckWords,
  listNameFor,
  membersProblem,
  needsOriginDns,
  originDnsFor,
  needsSniList,
  parseCoverSite,
  parseModes,
  parseSnis,
  resumeStep,
  runLines,
  setupModesFor,
  setupRail,
  snisProblem,
  shouldAutoOpenSetup,
} from './setupModel';

describe('resumeStep: a closed tab opens on the first step not done', () => {
  const ready = { exists: true, state: 'ready' as const, running: false };
  test.each([
    [{ backend: null, setup: null, nodes: null }, 'connect'],
    [{ backend: { slug: 'remnawave-primary' }, setup: null, nodes: null }, 'members'],
    [
      { backend: { slug: 'remnawave-primary' }, setup: null, nodes: 2, adoptPending: true },
      'connect',
    ],
    [
      {
        backend: { slug: 'remnawave-primary' },
        setup: { exists: false, state: null, running: false },
        nodes: 0,
      },
      'members',
    ],
    [
      {
        backend: { slug: 'remnawave-primary' },
        setup: { exists: true, state: 'pending' as const, running: true },
        nodes: 0,
      },
      'setup',
    ],
    [
      {
        backend: { slug: 'remnawave-primary' },
        setup: { exists: true, state: 'failed' as const, running: false },
        nodes: 0,
      },
      'setup',
    ],
    [{ backend: { slug: 'remnawave-primary' }, setup: ready, nodes: 0 }, 'node'],
    [{ backend: { slug: 'remnawave-primary' }, setup: ready, nodes: 1 }, 'reach'],
  ])('%j -> %s', (facts, step) => {
    expect(resumeStep(facts)).toBe(step);
  });
});

describe('how members connect', () => {
  test('three cards, direct REALITY recommended; the two REALITY ones take an SNI list', () => {
    expect(MEMBER_CARDS.map((c) => [c.mode, c.recommended, c.reality])).toEqual([
      ['privacy-reality', true, true],
      ['freedom-ws', false, false],
      ['freedom-reality', false, true],
    ]);
    expect(needsSniList(['freedom-ws'])).toBe(false);
    expect(needsSniList(['freedom-ws', 'privacy-reality'])).toBe(true);
    expect(needsSniList(['freedom-xhttp'])).toBe(true);
  });

  test('the set-up asks for the picks in seeded order, REALITY ones on the list', () => {
    const modes = setupModesFor(['freedom-ws', 'privacy-reality'], 'first-site-example');
    expect(modes.map((m) => [m.slug, m.familySlug ?? null])).toEqual([
      ['privacy-reality', 'first-site-example'],
      ['freedom-ws', null],
    ]);
    expect(modes[1]!.ws).toEqual({ path: '/ws', port: 8443 });
  });

  test('a pick from the URL: known modes only', () => {
    expect(parseModes('freedom-ws,nope,privacy-reality')).toEqual([
      'privacy-reality',
      'freedom-ws',
    ]);
    expect(parseModes('')).toEqual([]);
  });

  test('what keeps the step from going on', () => {
    expect(membersProblem([], false, false)).toBe('Pick at least one way.');
    expect(membersProblem(['privacy-reality'], false, false)).toBe('Make the SNI list first.');
    expect(membersProblem(['privacy-reality'], true, false)).toBeNull();
    // A WebSocket node needs a zone for its hostname, or its setup stops.
    expect(membersProblem(['freedom-ws'], false, false)).toBe('Pick the zone for node hostnames.');
    expect(membersProblem(['freedom-ws'], false, true)).toBeNull();
    expect(needsOriginDns(['privacy-reality', 'freedom-reality'])).toBe(false);
    expect(originDnsFor(['freedom-ws'], { accountId: 'a', zoneId: 'z' })).toEqual({
      accountId: 'a',
      zoneId: 'z',
    });
    expect(originDnsFor(['freedom-ws'], { accountId: 'a', zoneId: '' })).toBeNull();
    expect(originDnsFor(['privacy-reality'], { accountId: 'a', zoneId: 'z' })).toBeNull();
  });
});

describe('the SNI list form (no default site or SNI anywhere)', () => {
  test('a cover site: host, host:port, a pasted URL', () => {
    expect(parseCoverSite('site.example')).toEqual({ address: 'site.example', port: 443 });
    expect(parseCoverSite('https://Site.Example/path')).toEqual({
      address: 'site.example',
      port: 443,
    });
    expect(parseCoverSite('site.example:8443')).toEqual({ address: 'site.example', port: 8443 });
    expect(parseCoverSite('')).toEqual({ problem: 'Enter the cover site.' });
    expect(parseCoverSite('not a site')).toEqual({
      problem: 'Enter a host name, like site.example.',
    });
    expect(parseCoverSite('site.example:70000')).toEqual({
      problem: 'Enter a port from 1 to 65535.',
    });
  });

  test('SNIs: lines or commas, lowercased, no repeats', () => {
    expect(parseSnis('A.example\nb.example, a.example.\n\n')).toEqual(['a.example', 'b.example']);
    expect(snisProblem([])).toBe('Enter at least one SNI.');
    expect(snisProblem(['a.example', 'nope'])).toBe('nope is not a host name.');
    expect(snisProblem(['a.example'])).toBeNull();
  });

  test('the list is named after its site, never a slug a list has', () => {
    expect(listNameFor('www.site.example')).toEqual({
      label: 'First SNI list',
      slug: 'first-site-example',
    });
    expect(listNameFor('site.example', ['first-site-example'])).toEqual({
      label: 'First SNI list 2',
      slug: 'first-site-example-2',
    });
  });

  test('the check, in one sentence', () => {
    expect(listCheckWords({ ready: 0, waiting: 2, failing: 0 })).toEqual({
      line: 'Checking the SNIs against the cover site…',
      ready: false,
    });
    expect(listCheckWords({ ready: 1, waiting: 1, failing: 0 }).ready).toBe(true);
    expect(listCheckWords({ ready: 0, waiting: 0, failing: 2 }).line).toMatch(/^No SNI passed/);
  });
});

describe('the set-up run in words', () => {
  test('before it starts: nothing done', () => {
    expect(runLines(null).every((l) => l.state === 'todo')).toBe(true);
  });
  test('running: done up to its step', () => {
    const lines = runLines({ exists: true, state: 'pending', step: 'groups', running: true });
    expect(lines.map((l) => l.state)).toEqual([
      'done',
      'done',
      'done',
      'done',
      'running',
      'todo',
      'todo',
    ]);
  });
  test('stopped: the step it stopped on is marked', () => {
    const lines = runLines({ exists: true, state: 'failed', step: 'families', running: false });
    expect(lines[1]!.state).toBe('bad');
  });
  test('ready: every line done', () => {
    expect(
      runLines({ exists: true, state: 'ready', step: null, running: false }).every(
        (l) => l.state === 'done',
      ),
    ).toBe(true);
  });
});

describe('the rail', () => {
  test('done steps keep a summary; step 5 is optional', () => {
    const rail = setupRail('node', {
      backendName: 'remnawave-primary',
      modeTitles: ['Privacy Mode · REALITY', 'Freedom Mode · WebSocket'],
      setUp: true,
      nodeName: null,
      reached: false,
    });
    expect(rail.map((s) => [s.id, s.summary ?? null])).toEqual([
      ['connect', 'remnawave-primary'],
      ['members', 'Privacy Mode · REALITY, Freedom Mode · WebSocket'],
      ['setup', 'set up'],
      ['node', null],
      ['reach', null],
    ]);
    expect(rail[4]!.note).toBe('optional');
  });
});

describe('done', () => {
  test('the default, in words', () => {
    expect(doneWords(null, null)).toBe('Picking the default mode…');
    expect(doneWords({ served: true, changed: true }, 'Privacy · REALITY')).toBe(
      'New members get Privacy · REALITY: it is the default now.',
    );
    expect(doneWords({ served: false, changed: false }, null)).toMatch(/^No mode is served yet/);
  });
});

describe('Set up FCP opens on its own', () => {
  test('after sign-in while no backend exists, once per tab', () => {
    expect(shouldAutoOpenSetup({ pathname: '/admin/dashboard', seen: false, backends: 0 })).toBe(
      true,
    );
    expect(shouldAutoOpenSetup({ pathname: '/admin/dashboard', seen: true, backends: 0 })).toBe(
      false,
    );
  });
  test('never with a backend, before the read, or on its own page', () => {
    expect(shouldAutoOpenSetup({ pathname: '/admin/servers', seen: false, backends: 1 })).toBe(
      false,
    );
    expect(shouldAutoOpenSetup({ pathname: '/admin/servers', seen: false, backends: null })).toBe(
      false,
    );
    expect(shouldAutoOpenSetup({ pathname: '/admin/setup', seen: false, backends: 0 })).toBe(false);
  });
});
