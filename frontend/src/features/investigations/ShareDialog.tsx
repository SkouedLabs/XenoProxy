/** Who opens a case: its owner, then the people and groups the owner adds. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Lock, LogOut, User, Users, X } from 'lucide-react';
import { useState, type ReactNode } from 'react';

import { useAuth } from '@/app/auth-context';
import { Button, ErrorBanner, Input, Select, Skeleton } from '@/components/ui';
import { Dialog } from '@/components/ui/Dialog';
import { useToast } from '@/components/ui/Toast';
import { fill, strings } from '@/lib/i18n';
import { investigationsApi, messageOf, type Members } from './api';

interface Props {
  investigationId: string;
  isOwner: boolean;
  canWrite: boolean;
  onLeft: () => void;
}

const useMembers = (id: string) =>
  useQuery({
    queryKey: ['investigations', 'members', id],
    queryFn: () => investigationsApi.members(id),
  });

/** Shows whether the case is private, and opens the dialog that changes it. */
export function ShareButton(props: Props) {
  const [open, setOpen] = useState(false);
  const members = useMembers(props.investigationId);
  const count = (members.data?.users.length ?? 0) + (members.data?.groups.length ?? 0);
  const Icon = count > 0 ? Users : Lock;
  return (
    <>
      <Button
        size="sm"
        icon={<Icon className="h-4 w-4" aria-hidden />}
        title={strings.shareDialog.whoOpensThisCase}
        onClick={() => setOpen(true)}
      >
        {!members.data
          ? strings.common.share
          : count > 0
            ? fill(strings.shareDialog.sharedCount, { count })
            : strings.common.private}
      </Button>
      {open ? (
        <Dialog title={strings.shareDialog.whoOpensThisCase} onClose={() => setOpen(false)}>
          <ShareForm {...props} />
        </Dialog>
      ) : null}
    </>
  );
}

function ShareForm({ investigationId, isOwner, canWrite, onLeft }: Props) {
  const { user } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const members = useMembers(investigationId);
  const [username, setUsername] = useState('');
  const [groupId, setGroupId] = useState('');
  const editable = isOwner && canWrite;
  const groups = useQuery({
    queryKey: ['investigations', 'shareable-groups'],
    queryFn: investigationsApi.shareableGroups,
    enabled: editable,
  });

  const refused = (error: unknown) =>
    toast.error(strings.shareDialog.theSharingWasRefused, messageOf(error));
  const change = useMutation({
    mutationFn: (run: () => Promise<Members>) => run(),
    onSuccess: (next) => {
      queryClient.setQueryData(['investigations', 'members', investigationId], next);
      void queryClient.invalidateQueries({ queryKey: ['investigations', 'list'] });
      setUsername('');
      setGroupId('');
    },
    onError: refused,
  });
  const leave = useMutation({
    mutationFn: (userId: string) => investigationsApi.unshare(investigationId, userId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigations', 'list'] });
      onLeft();
    },
    onError: refused,
  });

  if (members.error)
    return (
      <ErrorBanner message={messageOf(members.error)} onRetry={() => void members.refetch()} />
    );
  if (!members.data) return <Skeleton className="h-32" />;

  const { owner, users, groups: shared } = members.data;
  const offered = (groups.data ?? []).filter((group) => !shared.some((s) => s.id === group.id));
  const self = isOwner ? undefined : users.find((member) => member.id === user?.id);

  const list = (items: { id: string; name: string }[], icon: ReactNode, empty: string) =>
    items.length === 0 ? (
      <p className="py-1.5 text-sm text-muted">{empty}</p>
    ) : (
      <ul className="divide-y divide-border-subtle text-sm">
        {items.map((item) => (
          <li key={item.id} className="flex min-h-10 items-center gap-2 py-1">
            <span className="shrink-0 text-faint">{icon}</span>
            <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{item.name}</span>
            {editable ? (
              <Button
                size="sm"
                variant="ghost"
                aria-label={fill(strings.shareDialog.stopSharingWithName, { name: item.name })}
                title={fill(strings.shareDialog.stopSharingWithName, { name: item.name })}
                icon={<X className="h-4 w-4" aria-hidden />}
                disabled={change.isPending}
                onClick={() =>
                  change.mutate(() =>
                    items === people
                      ? investigationsApi.unshare(investigationId, item.id)
                      : investigationsApi.unshareGroup(investigationId, item.id),
                  )
                }
              />
            ) : null}
          </li>
        ))}
      </ul>
    );
  const people = users.map((member) => ({ id: member.id, name: member.username }));

  return (
    <div className="space-y-4">
      <div className="space-y-1 text-sm">
        <p>{fill(strings.shareDialog.ownedBy, { owner })}</p>
        <p className="text-muted">
          {isOwner && users.length + shared.length === 0
            ? strings.shareDialog.onlyYou
            : strings.shareDialog.membersMayEdit}
        </p>
      </div>
      <div className="grid gap-6 sm:grid-cols-2">
        <section aria-labelledby="share-people">
          <h3 id="share-people" className="field-label">
            {strings.shareDialog.people}
          </h3>
          {list(people, <User className="h-4 w-4" aria-hidden />, strings.shareDialog.nobodyYet)}
          {editable ? (
            <form
              className="mt-2 flex gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                change.mutate(() => investigationsApi.share(investigationId, username.trim()));
              }}
            >
              <Input
                aria-label={strings.shareDialog.userName}
                placeholder={strings.shareDialog.userName}
                value={username}
                maxLength={128}
                autoComplete="off"
                required
                onChange={(event) => setUsername(event.target.value)}
              />
              <Button type="submit" disabled={!username.trim() || change.isPending}>
                {strings.common.add}
              </Button>
            </form>
          ) : null}
        </section>
        <section aria-labelledby="share-groups">
          <h3 id="share-groups" className="field-label">
            {strings.shareDialog.groups}
          </h3>
          {list(shared, <Users className="h-4 w-4" aria-hidden />, strings.shareDialog.noGroupYet)}
          {editable && offered.length > 0 ? (
            <form
              className="mt-2 flex gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                change.mutate(() => investigationsApi.shareGroup(investigationId, groupId));
              }}
            >
              <Select
                aria-label={strings.shareDialog.chooseAGroup}
                value={groupId}
                onChange={(event) => setGroupId(event.target.value)}
              >
                <option value="">{strings.shareDialog.chooseAGroup}</option>
                {offered.map((group) => (
                  <option key={group.id} value={group.id}>
                    {group.name}
                  </option>
                ))}
              </Select>
              <Button type="submit" disabled={!groupId || change.isPending}>
                {strings.common.add}
              </Button>
            </form>
          ) : editable && groups.data ? (
            <p className="mt-2 text-xs text-faint">{strings.shareDialog.noGroupToAdd}</p>
          ) : null}
        </section>
      </div>
      <p className="text-xs text-faint">{strings.shareDialog.scansFollowTlp}</p>
      {self ? (
        <Button
          variant="danger"
          size="sm"
          icon={<LogOut className="h-4 w-4" aria-hidden />}
          loading={leave.isPending}
          onClick={() => {
            if (window.confirm(strings.shareDialog.leaveConfirm)) leave.mutate(self.id);
          }}
        >
          {strings.shareDialog.leaveThisCase}
        </Button>
      ) : null}
    </div>
  );
}
