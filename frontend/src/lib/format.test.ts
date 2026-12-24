import { expect, test } from 'vitest';

import { formatDateTime, formatDuration, formatRelative, formatTtl, initialsOf } from './format';

test('a missing or unreadable date shows a dash', () => {
  for (const value of [null, undefined, '', 'not a date']) {
    expect(formatDateTime(value)).toBe('—');
    expect(formatRelative(value)).toBe('—');
  }
});

test('relative times use the largest unit that fits', () => {
  const ago = (seconds: number) => new Date(Date.now() - seconds * 1000).toISOString();
  expect(formatRelative(ago(30))).toBe('30 seconds ago');
  expect(formatRelative(ago(2 * 3600))).toBe('2 hours ago');
  expect(formatRelative(ago(86_400))).toBe('yesterday');
});

test('durations and cache lifetimes', () => {
  expect(formatDuration(null)).toBe('—');
  expect(formatDuration(999)).toBe('999 ms');
  expect(formatDuration(1500)).toBe('1.5 s');
  expect(formatDuration(120_000)).toBe('2 min');
  expect(formatTtl(0)).toBe('no cache');
  expect(formatTtl(86_400)).toBe('1 d');
});

test('initials from a local or a directory name', () => {
  expect(initialsOf('Alice Durand')).toBe('AD');
  expect(initialsOf('alice.durand')).toBe('AD');
  expect(initialsOf('alice')).toBe('AL');
  expect(initialsOf('  ')).toBe('?');
});
