/** The account's open sessions, each of which its owner can end. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LogOut } from 'lucide-react';

import { Badge, Button, Card, ErrorBanner, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { api } from '@/lib/api-client';
import { formatDateTime, formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { UserSession } from '@/lib/types';

export function SessionsPanel() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const sessions = useQuery({
    queryKey: ['auth', 'sessions'],
    queryFn: () => api.get<UserSession[]>('/auth/sessions'),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.delete(`/auth/sessions/${id}`),
    onSuccess: () => {
      toast.success(strings.sessionsPanel.theSessionHasBeenEnded);
      void queryClient.invalidateQueries({ queryKey: ['auth', 'sessions'] });
    },
  });

  return (
    <Card title={strings.sessionsPanel.openSessions}>
      {sessions.error ? <ErrorBanner message={sessions.error.message} /> : null}
      {revoke.error ? <ErrorBanner message={revoke.error.message} /> : null}
      {sessions.isLoading ? <Skeleton className="h-20" /> : null}
      <ul className="divide-y divide-border">
        {(sessions.data ?? []).map((session) => (
          <li key={session.id} className="flex items-center justify-between gap-2 py-2">
            <div className="min-w-0">
              <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                {session.ip_address ?? strings.sessionsPanel.unknownAddress}
                {session.current ? (
                  <Badge tone="success">{strings.sessionsPanel.thisSession}</Badge>
                ) : null}
              </p>
              <p className="mt-0.5 break-words text-xs text-muted">
                {fill(strings.sessionsPanel.signedInCreatedatLastSeenLastseenat, {
                  createdat: formatDateTime(session.created_at),
                  lastseenat: formatRelative(session.last_seen_at),
                })}
              </p>
              <p className="mt-0.5 break-words text-xs text-muted">
                {session.user_agent ?? strings.sessionsPanel.unknownBrowser}
              </p>
            </div>
            {session.current ? null : (
              <Button
                variant="danger"
                aria-label={fill(strings.sessionsPanel.endTheSessionFromIpaddress, {
                  ipaddress: session.ip_address ?? strings.sessionsPanel.anUnknownAddress,
                })}
                loading={revoke.isPending && revoke.variables === session.id}
                onClick={() => {
                  const from = session.ip_address ?? strings.sessionsPanel.anUnknownAddress;
                  if (window.confirm(fill(strings.sessionsPanel.endTheSessionFromFrom, { from })))
                    revoke.mutate(session.id);
                }}
                icon={<LogOut className="h-4 w-4" aria-hidden />}
              />
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}
