/**
 * The sign-in legal notice, shown before the workspace to a signed-in analyst
 * who has not accepted it yet (or whose acceptance has lapsed after 24 hours).
 *
 * Refusing is a sign-out: the analyst gets no workspace, and the notice comes
 * back at the next sign-in. The text is an administrator's, shown as plain text.
 */

import { Markdown } from '@/components/ui/Markdown';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';

import { useAuth } from '@/app/auth-context';
import { Button, Card } from '@/components/ui';
import { LogoLockup } from '@/components/ui/Logo';
import { api, ApiError } from '@/lib/api-client';
import type { LegalNotice } from '@/lib/types';

export function LegalNoticePage() {
  const { refresh, signOut } = useAuth();

  const notice = useQuery({
    queryKey: ['auth', 'legal'],
    queryFn: () => api.get<LegalNotice>('/auth/legal'),
    retry: false,
  });

  const accept = useMutation({
    mutationFn: () => api.post('/auth/legal/accept'),
    onSuccess: () => refresh(),
  });

  const refuse = useMutation({
    mutationFn: () => api.post('/auth/legal/refuse'),
    onSettled: () => signOut(),
  });

  const busy = accept.isPending || refuse.isPending;
  const failure = accept.error ?? refuse.error ?? notice.error;
  const data = notice.data;

  return (
    <div className="flex min-h-full items-center justify-center bg-canvas p-4 text-text">
      <div className="w-full max-w-2xl">
        <div className="mb-6 flex justify-center">
          <LogoLockup size={36} />
        </div>

        <Card className="p-0">
          <div className="flex items-start gap-3 border-b border-border px-6 py-5">
            <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary-soft text-primary">
              <ShieldCheck className="h-5 w-5" aria-hidden />
            </span>
            <div className="min-w-0">
              <h1 className="text-lg font-semibold">{data?.title || 'Before you continue'}</h1>
              <p className="mt-1 text-sm text-muted">
                Read the terms below. You can use XenoProxy once you have accepted them.
              </p>
            </div>
          </div>

          <div className="px-6 py-5">
            {notice.isPending ? (
              <p className="text-sm text-muted" role="status">
                Loading the terms…
              </p>
            ) : data?.enabled && data.body ? (
              <div
                tabIndex={0}
                role="region"
                aria-label={data.title || 'Terms of use'}
                className="max-h-[50vh] overflow-y-auto rounded-lg border border-border bg-surface px-4 py-3.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <Markdown source={data.body} />
              </div>
            ) : (
              <p className="text-sm text-muted">No terms are configured on this instance.</p>
            )}

            {failure ? (
              <p role="alert" className="mt-4 text-sm text-danger">
                {failure instanceof ApiError ? failure.message : 'The request could not be completed.'}
              </p>
            ) : null}
          </div>

          <div className="flex flex-col-reverse gap-2 border-t border-border bg-surface px-6 py-4 sm:flex-row sm:justify-between">
            <Button
              variant="ghost"
              onClick={() => refuse.mutate()}
              disabled={busy}
              loading={refuse.isPending}
            >
              Refuse and sign out
            </Button>
            <Button
              variant="primary"
              onClick={() => accept.mutate()}
              disabled={busy || notice.isPending}
              loading={accept.isPending}
            >
              I accept these terms
            </Button>
          </div>
        </Card>

        <p className="mt-4 text-center text-xs text-faint">
          Accepting is remembered for 24 hours on this account.
        </p>
      </div>
    </div>
  );
}
