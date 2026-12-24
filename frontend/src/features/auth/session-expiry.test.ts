import { describe, expect, it } from 'vitest';

import { sessionEnd } from './session-expiry';

const start = Date.parse('2026-01-01T10:00:00Z');
const at = (minutes: number) => start + minutes * 60_000;
const clock = {
  now: at(0),
  lastAnsweredAt: start,
  idleSeconds: 3600,
  expiresAt: '2026-01-01T18:00:00Z',
};

describe('sessionEnd', () => {
  it('stays quiet until two minutes before the idle limit', () => {
    expect(sessionEnd({ ...clock, now: at(57) })?.warn).toBe(false);
    expect(sessionEnd({ ...clock, now: at(58) })).toEqual({
      remainingMs: 120_000,
      absolute: false,
      warn: true,
    });
  });

  it('starts over after another answer from the server', () => {
    expect(sessionEnd({ ...clock, now: at(58), lastAnsweredAt: at(57) })?.warn).toBe(false);
  });

  it('says when the maximum length is the reason', () => {
    const end = sessionEnd({ ...clock, now: at(479), lastAnsweredAt: at(479) });
    expect(end).toEqual({ remainingMs: 60_000, absolute: true, warn: true });
  });

  it('never goes below zero and has nothing to say without limits', () => {
    expect(sessionEnd({ ...clock, now: at(90) })?.remainingMs).toBe(0);
    expect(sessionEnd({ ...clock, idleSeconds: null, expiresAt: null })).toBeNull();
  });
});
