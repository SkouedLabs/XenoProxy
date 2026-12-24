/** Tells an administrator about a sign-in from an address or browser not seen before. */

import { TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

import { useAuth } from '@/app/auth-context';
import { Button } from '@/components/ui';
import { formatDateTime } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';

const DISMISSED_KEY = 'xenoproxy.new-sign-in.dismissed';

function readDismissed(): number {
  try {
    return Number(window.localStorage.getItem(DISMISSED_KEY)) || 0;
  } catch {
    return 0;
  }
}

export function NewSignInNotice() {
  const notice = useAuth().user?.new_sign_in ?? null;
  const [dismissed, setDismissed] = useState(readDismissed);
  if (!notice || notice.id <= dismissed) return null;

  const dismiss = () => {
    setDismissed(notice.id);
    try {
      window.localStorage.setItem(DISMISSED_KEY, String(notice.id));
    } catch {
      // Without storage the notice only comes back on the next page load.
    }
  };

  return (
    <section
      aria-label={strings.newSignIn.title}
      className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-warning-border bg-warning-soft px-4 py-3"
    >
      <TriangleAlert className="h-4 w-4 shrink-0 text-warning" aria-hidden />
      <div className="min-w-0 flex-1 basis-60 text-sm">
        <p className="font-semibold">{strings.newSignIn.title}</p>
        <p className="break-words text-muted">
          {fill(strings.newSignIn.detail, {
            when: formatDateTime(notice.occurred_at),
            address: notice.ip_address ?? strings.newSignIn.unknownAddress,
            agent: notice.user_agent ?? strings.newSignIn.unknownAgent,
          })}
        </p>
      </div>
      <Link to="/settings" className="text-sm font-medium text-primary hover:underline">
        {strings.newSignIn.review}
      </Link>
      <Button size="sm" onClick={dismiss}>
        {strings.newSignIn.dismiss}
      </Button>
    </section>
  );
}
