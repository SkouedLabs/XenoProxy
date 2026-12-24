/** Warns two minutes before the session ends and offers to extend it. */

import { useEffect, useRef, useState } from 'react';

import { useAuth } from '@/app/auth-context';
import { Button, ErrorBanner } from '@/components/ui';
import { Dialog } from '@/components/ui/Dialog';
import { lastAnsweredAt, serverNow } from '@/lib/api-client';
import { fill, strings } from '@/lib/i18n';
import { sessionEnd, type SessionEnd } from '../session-expiry';

export function SessionExpiry() {
  const { user, refresh } = useAuth();
  const [end, setEnd] = useState<SessionEnd | null>(null);
  const [closed, setClosed] = useState(false);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const reread = useRef(false);

  const idleSeconds = user?.session_idle_seconds ?? null;
  const expiresAt = user?.session_expires_at ?? null;

  useEffect(() => {
    const tick = () => {
      const next = sessionEnd({
        now: serverNow(),
        lastAnsweredAt: lastAnsweredAt(),
        idleSeconds,
        expiresAt,
      });
      setEnd(next?.warn ? next : null);
      if (!next?.warn) {
        setClosed(false);
        setFailed(false);
        reread.current = false;
      } else if (next.remainingMs === 0 && !reread.current) {
        // The server decides: another tab may have kept the session open.
        reread.current = true;
        void refresh();
      }
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [idleSeconds, expiresAt, refresh]);

  if (!end || closed) return null;

  const stay = async () => {
    const before = lastAnsweredAt();
    setPending(true);
    setFailed(false);
    await refresh();
    setFailed(lastAnsweredAt() === before);
    setPending(false);
  };
  const seconds = Math.ceil(end.remainingMs / 1000);

  return (
    <Dialog title={strings.session.title} onClose={() => setClosed(true)}>
      <div className="space-y-3">
        {failed ? <ErrorBanner message={strings.session.failed} /> : null}
        <p className="text-sm text-muted">
          {fill(end.absolute ? strings.session.absolute : strings.session.idle, { seconds })}
        </p>
        <div className="flex justify-end gap-2">
          {end.absolute ? (
            <Button onClick={() => setClosed(true)}>{strings.session.close}</Button>
          ) : (
            <Button variant="primary" loading={pending} onClick={() => void stay()}>
              {strings.session.stay}
            </Button>
          )}
        </div>
      </div>
    </Dialog>
  );
}
