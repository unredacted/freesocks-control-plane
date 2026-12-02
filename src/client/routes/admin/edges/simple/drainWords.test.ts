import { describe, expect, test } from 'vitest';
import {
  clockWords,
  drainLength,
  endNowWords,
  replaceDrainMinutes,
  retiringWords,
} from './drainWords';
import { statusText, type StatusWords } from './statusWords';

// Local-time fixtures: the words are about the admin's own clock.
const NOW = new Date(2026, 9, 17, 23, 18);
const iso = (d: Date) => d.toISOString();
const fact = (s: StatusWords, label: string) => s.facts.find((f) => f.label === label)?.text;

describe('drain words', () => {
  test('a drain length reads in hours and minutes', () => {
    expect(drainLength(1440)).toBe('24 h');
    expect(drainLength(4320)).toBe('3 d');
    expect(drainLength(60)).toBe('1 h');
    expect(drainLength(90)).toBe('1 h 30 min');
    expect(drainLength(45)).toBe('45 min');
  });

  test('a clock time says the day when it is not today', () => {
    expect(clockWords(new Date(2026, 9, 17, 23, 45), NOW)).toBe('23:45');
    expect(clockWords(new Date(2026, 9, 18, 8, 30), NOW)).toBe('08:30 tomorrow');
    expect(clockWords(new Date(2026, 9, 19, 8, 30), NOW)).toBe('08:30 on 19 Oct');
  });

  test('a retiring address: a short headline, and its facts each on their own line', () => {
    const edge = {
      status: 'draining',
      publication: 'draining',
      drainUntil: iso(new Date(2026, 9, 18, 8, 30)),
      managed: true,
      burnedAt: null,
    };
    expect(retiringWords(edge, NOW.getTime())).toEqual({
      word: 'Retiring',
      headline: 'Retiring · taken out of use',
      facts: [
        {
          label: 'Why',
          text: 'Taken out of use. Until it is deleted it can still be kept as a spare.',
        },
        {
          label: 'Members',
          text: 'No one new gets it. Members who have it are moved off it when their app next refreshes.',
        },
        { label: 'Deleted', text: 'In 9 h 12 min (around 08:30 tomorrow), then billing stops.' },
      ],
      left: '9 h 12 min (around 08:30 tomorrow)',
      canDelete: true,
      canKeep: true,
      held: false,
    });
    // Past its drain: the next 5-minute check deletes it.
    expect(
      fact(
        retiringWords({ ...edge, drainUntil: iso(new Date(2026, 9, 17, 23, 0)) }, NOW.getTime()),
        'Deleted',
      ),
    ).toBe("At FCP's next check (every 5 minutes), then billing stops.");
    // A burned address never comes back as a spare.
    const burned = retiringWords({ ...edge, burnedAt: iso(NOW) }, NOW.getTime());
    expect(burned.headline).toBe('Retiring · replaced as blocked');
    expect(fact(burned, 'Why')).toBe('Replaced as blocked, so it never comes back as a spare.');
    expect(burned.canKeep).toBe(false);
    expect(burned.canDelete).toBe(true);
    // FCP did not create an observe-only address: nothing is billed through it.
    const observed = retiringWords({ ...edge, managed: false }, NOW.getTime());
    expect(fact(observed, 'Tracking ends')).toBe('In 9 h 12 min (around 08:30 tomorrow).');
    expect(fact(observed, 'At your provider')).toBe('FCP did not create it, so delete it there.');
    expect(statusText(observed)).not.toMatch(/billing stops/);
  });

  test('Delete now deletes what FCP created; an observe-only address is only forgotten', () => {
    const edge = {
      status: 'draining',
      publication: 'draining',
      drainUntil: iso(new Date(2026, 9, 18, 8, 30)),
      managed: true,
      burnedAt: null,
    };
    const managed = endNowWords(edge, '198.51.100.44', NOW.getTime());
    expect(managed.label).toBe('Delete now');
    expect(managed.body).toMatch(/lose it now/);
    expect(managed.body).toMatch(/would be deleted in 9 h 12 min \(around 08:30 tomorrow\)/);
    expect(managed.body).toMatch(/at the provider .* billing stops\.$/);
    const observed = endNowWords({ ...edge, managed: false }, '198.51.100.44', NOW.getTime());
    expect(observed.label).toBe('Stop tracking');
    expect(observed.title).toBe('Stop tracking 198.51.100.44 now?');
    // Never claims a provider delete FCP does not make.
    expect(observed.body).not.toMatch(/FCP deletes|billing stops/);
    expect(observed.body).toMatch(/keeps billing, until you delete it at your provider/);
    expect(observed.done).toMatch(/Delete it at your provider\.$/);
  });

  test('an address being deleted offers no action', () => {
    expect(
      retiringWords(
        {
          status: 'destroying',
          publication: 'unpublished',
          drainUntil: null,
          managed: true,
          burnedAt: null,
        },
        NOW.getTime(),
      ),
    ).toEqual({
      word: 'Being deleted',
      headline: 'Being deleted',
      facts: [
        { label: 'Deleted', text: 'FCP removes it at the provider now, then billing stops.' },
      ],
      left: null,
      canDelete: false,
      canKeep: false,
      held: false,
    });
  });

  test('a CDN front kept up for apps that have not refreshed says how many and the latest', () => {
    const edge = {
      status: 'draining',
      publication: 'draining',
      drainUntil: iso(new Date(2026, 9, 17, 21, 0)),
      managed: true,
      burnedAt: iso(new Date(2026, 9, 17, 19, 0)),
      drainHold: {
        until: iso(new Date(2026, 10, 16, 19, 0)),
        holders: 10_163,
        countedAt: iso(NOW),
      },
    };
    const r = retiringWords(edge, NOW.getTime());
    expect(r.held).toBe(true);
    expect(r.headline).toBe('Retiring · replaced as blocked');
    expect(r.facts.map((f) => f.label)).toEqual(['Why', 'Members', 'Still used', 'Deleted']);
    expect(fact(r, 'Still used')).toBe('10,163 apps may still use it, so it is kept up for them.');
    // How long from now (the hours move with a clock change), and the clock time.
    expect(fact(r, 'Deleted')).toMatch(
      /^Once they have refreshed, or in 29 d \d+ h at the latest \(19:00 on 16 Nov\)\. Then billing stops\.$/,
    );
    expect(r.canDelete).toBe(true);
    // Not counted yet.
    expect(
      fact(
        retiringWords({ ...edge, drainHold: { ...edge.drainHold, holders: null } }, NOW.getTime()),
        'Still used',
      ),
    ).toMatch(/^FCP is counting the apps that may still use it\./);
    // Delete now says it stays up, not when it would be deleted.
    const end = endNowWords(edge, 'front.example.org', NOW.getTime());
    expect(end.body).toMatch(/Left alone it stays up until 19:00 on 16 Nov at the latest\./);
    // Still inside its drain: the ordinary words.
    expect(
      retiringWords({ ...edge, drainUntil: iso(new Date(2026, 9, 18, 8, 30)) }, NOW.getTime()).held,
    ).toBe(false);
  });

  test('a replace drains for the origin drain, a burn for the burned drain', () => {
    expect(replaceDrainMinutes('rotate', 1440, 60)).toBe(1440);
    expect(replaceDrainMinutes('burn', 1440, 60)).toBe(60);
    expect(replaceDrainMinutes('burn', 1440, null)).toBeNull();
  });

  test('no em-dashes in any of it', () => {
    const base = {
      status: 'draining',
      publication: 'draining',
      drainUntil: iso(new Date(2026, 9, 18, 8, 30)),
      managed: true,
      burnedAt: null,
    };
    const lines = [
      { ...base, drainUntil: null },
      base,
      { ...base, managed: false },
      { ...base, burnedAt: iso(NOW) },
      { ...base, status: 'destroying' },
    ].map((e) => statusText(retiringWords(e, NOW.getTime())));
    for (const l of lines) expect(l).not.toMatch(/—/);
  });
});
