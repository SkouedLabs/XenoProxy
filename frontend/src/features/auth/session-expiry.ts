/** When the current session ends, from what the server said about it. */

export const WARNING_MS = 120_000;

export interface SessionClock {
  /** Server time, in milliseconds. */
  now: number;
  /** When the server last answered a signed-in request, in server time. */
  lastAnsweredAt: number;
  idleSeconds: number | null;
  expiresAt: string | null;
}

export interface SessionEnd {
  remainingMs: number;
  /** The maximum length is reached: activity does not push it back. */
  absolute: boolean;
  warn: boolean;
}

/** Null when the server gave no limit, as with an API key. */
export function sessionEnd(clock: SessionClock): SessionEnd | null {
  const idleEnd =
    clock.idleSeconds === null ? Infinity : clock.lastAnsweredAt + clock.idleSeconds * 1000;
  const absoluteEnd = clock.expiresAt === null ? Infinity : Date.parse(clock.expiresAt);
  const end = Math.min(idleEnd, absoluteEnd);
  if (!Number.isFinite(end)) return null;
  const remainingMs = Math.max(0, end - clock.now);
  return { remainingMs, absolute: absoluteEnd <= idleEnd, warn: remainingMs <= WARNING_MS };
}
