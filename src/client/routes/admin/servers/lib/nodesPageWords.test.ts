import { describe, expect, test } from 'vitest';
import {
  STALE_READ_MS,
  backendCardWords,
  backendTypeLabel,
  readAgo,
  type BackendCardInput,
} from './nodesPageWords';

const NOW = Date.parse('2026-12-07T12:00:00.000Z');
const card = (over: Partial<BackendCardInput> = {}): BackendCardInput => ({
  name: 'eu-1',
  backend: 'remnawave',
  isActive: true,
  observable: true,
  writable: true,
  ok: true,
  observedAt: new Date(NOW - 2 * 60_000).toISOString(),
  counts: { nodes: 6 },
  ...over,
});
const ctx = { observeOn: true, manageOn: true, worst: null, now: NOW } as const;

describe('readAgo', () => {
  test('minutes, hours, days', () => {
    expect(readAgo(10_000)).toBe('read just now');
    expect(readAgo(2 * 60_000)).toBe('read 2 min ago');
    expect(readAgo(3 * 3_600_000)).toBe('read 3 h ago');
    expect(readAgo(4 * 86_400_000)).toBe('read 4 days ago');
    expect(readAgo(-5)).toBe('read just now');
  });
});

describe('backendCardWords', () => {
  test('a read backend: its type and nodes, when it was read, the changes switch', () => {
    expect(backendCardWords(card(), ctx)).toEqual({
      tone: 'ok',
      type: 'Remnawave · 6 nodes',
      line: 'read 2 min ago · changes from here on',
      stale: false,
    });
    expect(
      backendCardWords(card({ counts: { nodes: 1 } }), { ...ctx, manageOn: false }),
    ).toMatchObject({
      type: 'Remnawave · 1 node',
      line: 'read 2 min ago',
    });
  });

  test('its colour is the worst of its rows', () => {
    expect(backendCardWords(card(), { ...ctx, worst: 'warn' }).tone).toBe('warn');
    expect(backendCardWords(card(), { ...ctx, worst: 'bad' }).tone).toBe('bad');
  });

  test('switched off, never read, could not be read, nothing to read', () => {
    expect(backendCardWords(card({ isActive: false }), ctx)).toMatchObject({
      tone: 'muted',
      line: 'switched off',
    });
    expect(backendCardWords(card({ observedAt: null }), ctx)).toMatchObject({
      tone: 'muted',
      line: 'not read yet',
    });
    expect(backendCardWords(card({ ok: false }), ctx)).toMatchObject({
      tone: 'bad',
      line: 'could not be read',
    });
    expect(
      backendCardWords(
        card({ backend: 'outline', observable: false, writable: false, counts: null }),
        ctx,
      ),
    ).toEqual({ tone: 'muted', type: 'Outline', line: 'nothing to show here', stale: false });
  });

  test('a read that has fallen behind is a warning, unless regular reading is off', () => {
    const old = card({ observedAt: new Date(NOW - STALE_READ_MS - 60_000).toISOString() });
    expect(backendCardWords(old, ctx)).toMatchObject({
      tone: 'warn',
      stale: true,
      line: 'read 1 h ago · changes from here on',
    });
    expect(backendCardWords(old, { ...ctx, observeOn: false })).toMatchObject({
      tone: 'ok',
      stale: false,
      line: 'read 1 h ago · changes from here on',
    });
    // A critical row stays critical.
    expect(backendCardWords(old, { ...ctx, worst: 'bad' }).tone).toBe('bad');
  });

  test('a backend FCP cannot write says nothing about the changes switch', () => {
    expect(backendCardWords(card({ writable: false }), ctx).line).toBe('read 2 min ago');
  });

  test('type labels', () => {
    expect(backendTypeLabel('remnawave')).toBe('Remnawave');
    expect(backendTypeLabel('outline')).toBe('Outline');
    expect(backendTypeLabel('other')).toBe('other');
  });
});
