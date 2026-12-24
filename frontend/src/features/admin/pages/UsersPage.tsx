/**
 * Accounts: create, edit, move between groups, reset, remove.
 *
 * A created account's password is shown **once**, because that is all the
 * backend ever returns: it is stored hashed and there is no second chance to
 * read it. The panel therefore insists on it rather than tucking it into a
 * toast that disappears after four seconds.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, KeyRound, Plus, ShieldOff, Trash2, UserPlus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { useAuth } from '@/app/auth-context';
import { Badge, Button, Card, ErrorBanner, Field, Input, Select, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { formatDateTime, formatRelative } from '@/lib/format';
import { fill, rich, strings } from '@/lib/i18n';
import type { GroupRecord, Role, UserCreated, UserDetail } from '@/lib/types';
import { adminApi, type UserPayload } from '../api';

const ROLES: Role[] = ['analyst', 'admin'];

function CredentialOnce({ account, onDismiss }: { account: UserCreated; onDismiss: () => void }) {
  const toast = useToast();
  return (
    <Card className="mb-4">
      <div className="rounded-lg border border-warning-border bg-warning-soft p-3">
        <p className="text-sm font-medium">
          {rich(strings.usersPage.thePasswordOfUsername, {
            username: <strong>{account.username}</strong>,
          })}
        </p>
        <p className="mt-1 text-xs text-muted">
          {strings.usersPage.shownOnceItIsStoredHashedAndCannotBe}
        </p>
        <p className="mt-2 break-all font-mono text-sm">{account.initial_password}</p>
        <div className="mt-3 flex gap-2">
          <Button
            onClick={() =>
              void navigator.clipboard
                .writeText(account.initial_password)
                .then(() => toast.success(strings.usersPage.passwordCopied))
                .catch(() =>
                  toast.error(
                    strings.usersPage.couldNotCopy,
                    strings.usersPage.selectItAndCopyItByHand,
                  ),
                )
            }
            icon={<Copy className="h-4 w-4" aria-hidden />}
          >
            {strings.common.copy}
          </Button>
          <Button
            variant="primary"
            onClick={onDismiss}
            icon={<Check className="h-4 w-4" aria-hidden />}
          >
            {strings.usersPage.iHandedItOver}
          </Button>
        </div>
      </div>
    </Card>
  );
}

function CreateForm({
  groups,
  onCancel,
  onSubmit,
  submitting,
}: {
  groups: GroupRecord[];
  onCancel: () => void;
  onSubmit: (payload: UserPayload) => void;
  submitting: boolean;
}) {
  const defaults = useMemo(() => groups.filter((group) => group.is_default), [groups]);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [chosen, setChosen] = useState<string[]>(() => defaults.map((group) => group.id));
  const [password, setPassword] = useState('');

  return (
    <Card
      title={strings.usersPage.newAccount}
      description={strings.usersPage.aLocalAccountIdentitiesFromSingle}
      className="mb-4"
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit({
            username: username.trim(),
            display_name: displayName.trim() || null,
            email: email.trim() || null,
            role,
            group_ids: chosen,
            password: password.trim() || null,
          });
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            label={strings.usersPage.username}
            htmlFor="new-username"
            required
            hint={strings.usersPage.lettersDigitsAnd}
          >
            <Input
              id="new-username"
              autoFocus
              required
              maxLength={128}
              pattern="[A-Za-z0-9._@+\-]+"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
            />
          </Field>
          <Field label={strings.usersPage.displayName} htmlFor="new-display">
            <Input
              id="new-display"
              maxLength={256}
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
            />
          </Field>
          <Field label={strings.usersPage.eMail} htmlFor="new-email">
            <Input
              id="new-email"
              type="email"
              maxLength={320}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </Field>
          <Field label={strings.usersPage.role} htmlFor="new-role">
            <Select
              id="new-role"
              value={role}
              onChange={(event) => setRole(event.target.value as Role)}
            >
              {ROLES.map((entry) => (
                <option key={entry} value={entry}>
                  {entry}
                </option>
              ))}
            </Select>
          </Field>
        </div>

        <Field
          label={strings.common.password}
          htmlFor="new-password"
          hint={strings.usersPage.leaveItEmptyAndAStrongOneIsGenerated}
        >
          <Input
            id="new-password"
            type="password"
            autoComplete="new-password"
            minLength={12}
            maxLength={128}
            placeholder={strings.usersPage.generatedIfLeftEmpty}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </Field>

        <fieldset className="mb-4">
          <legend className="field-label">
            {fill(strings.usersPage.groupsCountSelected, { count: chosen.length })}
          </legend>
          <p className="mb-2 text-xs text-muted">
            {strings.usersPage.membershipDecidesWhichJobsTheAccount}
          </p>
          {groups.length === 0 ? (
            <p className="text-xs text-muted">{strings.usersPage.noGroupExistsYet}</p>
          ) : (
            <div className="grid gap-2 sm:grid-cols-3">
              {groups.map((group) => (
                <label key={group.id} className="flex items-center gap-1.5 text-sm">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={chosen.includes(group.id)}
                    onChange={() =>
                      setChosen((current) =>
                        current.includes(group.id)
                          ? current.filter((entry) => entry !== group.id)
                          : [...current, group.id],
                      )
                    }
                  />
                  {group.name}
                  {group.grants_admin ? (
                    <Badge tone="warning">{strings.usersPage.admin}</Badge>
                  ) : null}
                </label>
              ))}
            </div>
          )}
        </fieldset>

        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onCancel}>
            {strings.common.cancel}
          </Button>
          <Button
            type="submit"
            variant="primary"
            loading={submitting}
            disabled={!username.trim()}
            icon={<UserPlus className="h-4 w-4" aria-hidden />}
          >
            {strings.common.create}
          </Button>
        </div>
      </form>
    </Card>
  );
}

function GroupPicker({
  account,
  groups,
  onSave,
  saving,
}: {
  account: UserDetail;
  groups: GroupRecord[];
  onSave: (groupIds: string[]) => void;
  saving: boolean;
}) {
  const [chosen, setChosen] = useState<string[]>(account.group_ids);
  const dirty =
    chosen.length !== account.group_ids.length ||
    chosen.some((id) => !account.group_ids.includes(id));

  return (
    <div className="mt-2 rounded-lg border border-border p-3">
      <p className="field-label">{strings.common.groups}</p>
      <div className="grid gap-2 sm:grid-cols-3">
        {groups.map((group) => (
          <label key={group.id} className="flex items-center gap-1.5 text-sm">
            <input
              type="checkbox"
              className="h-4 w-4"
              checked={chosen.includes(group.id)}
              onChange={() =>
                setChosen((current) =>
                  current.includes(group.id)
                    ? current.filter((entry) => entry !== group.id)
                    : [...current, group.id],
                )
              }
            />
            {group.name}
          </label>
        ))}
      </div>
      <div className="mt-3 flex justify-end">
        <Button variant="primary" loading={saving} disabled={!dirty} onClick={() => onSave(chosen)}>
          {strings.usersPage.saveTheMembership}
        </Button>
      </div>
    </div>
  );
}

export function UsersPage() {
  const [params, setParams] = useSearchParams();
  const queryClient = useQueryClient();
  const toast = useToast();
  const { user: current } = useAuth();

  const creating = params.get('new') === '1';
  const expanded = params.get('open') ?? '';
  const [created, setCreated] = useState<UserCreated | null>(null);

  const usersQuery = useQuery({ queryKey: ['admin', 'users'], queryFn: adminApi.users });
  const groupsQuery = useQuery({ queryKey: ['admin', 'groups'], queryFn: adminApi.groups });

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] });
    void queryClient.invalidateQueries({ queryKey: ['admin', 'groups'] });
  }

  function reportError(title: string) {
    return (error: unknown) =>
      toast.error(
        title,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
  }

  const createMutation = useMutation({
    mutationFn: adminApi.createUser,
    onSuccess: (account) => {
      setCreated(account);
      setParam('new', '');
      toast.success(fill(strings.usersPage.usernameCreated, { username: account.username }));
      invalidate();
    },
    onError: reportError(strings.usersPage.theAccountCouldNotBeCreated),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: Parameters<typeof adminApi.updateUser>[1] }) =>
      adminApi.updateUser(id, patch),
    onSuccess: () => {
      toast.success(strings.usersPage.accountUpdated);
      invalidate();
    },
    onError: reportError(strings.usersPage.theAccountCouldNotBeUpdated),
  });

  const groupsMutation = useMutation({
    mutationFn: ({ id, groupIds }: { id: string; groupIds: string[] }) =>
      adminApi.setUserGroups(id, groupIds),
    onSuccess: () => {
      toast.success(strings.usersPage.membershipSaved);
      invalidate();
    },
    onError: reportError(strings.usersPage.theMembershipCouldNotBeSaved),
  });

  const resetMutation = useMutation({
    mutationFn: (id: string) => adminApi.resetUserPassword(id),
    onSuccess: (account) => {
      setCreated(account);
      toast.success(
        fill(strings.usersPage.thePasswordOfUsernameWasReset, { username: account.username }),
      );
      invalidate();
    },
    onError: reportError(strings.usersPage.thePasswordCouldNotBeReset),
  });

  const clearMfaMutation = useMutation({
    mutationFn: (id: string) => adminApi.clearUserMfa(id),
    onSuccess: (response) => {
      toast.success(strings.usersPage.twoFactorCleared, response.message);
      invalidate();
    },
    onError: reportError(strings.usersPage.theEnrolmentCouldNotBeCleared),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => adminApi.deleteUser(id),
    onSuccess: () => {
      toast.success(strings.usersPage.accountDeleted);
      invalidate();
    },
    onError: reportError(strings.usersPage.theAccountCouldNotBeDeleted),
  });

  const groups = groupsQuery.data ?? [];
  const users = usersQuery.data ?? [];
  const admins = users.filter((entry) => entry.role === 'admin' && entry.is_active).length;

  return (
    <div className="mx-auto max-w-5xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.usersPage.users]}
        title={strings.usersPage.accounts}
        description={strings.usersPage.localAccountsAreCreatedHereAn}
        actions={
          <>
            <Badge>{fill(strings.usersPage.countAccountS, { count: users.length })}</Badge>
            <Button
              variant="primary"
              onClick={() => setParam('new', creating ? '' : '1')}
              icon={<Plus className="h-4 w-4" aria-hidden />}
            >
              {strings.usersPage.newAccount}
            </Button>
          </>
        }
      />

      {created ? <CredentialOnce account={created} onDismiss={() => setCreated(null)} /> : null}

      {creating ? (
        <CreateForm
          groups={groups}
          onCancel={() => setParam('new', '')}
          onSubmit={(payload) => createMutation.mutate(payload)}
          submitting={createMutation.isPending}
        />
      ) : null}

      {usersQuery.isLoading ? (
        <Skeleton className="h-64" />
      ) : usersQuery.error ? (
        <ErrorBanner
          message={
            usersQuery.error instanceof ApiError
              ? usersQuery.error.message
              : strings.usersPage.theAccountsCouldNotBeLoaded
          }
          onRetry={() => void usersQuery.refetch()}
        />
      ) : (
        <div className="space-y-2">
          {users.map((account) => {
            const isSelf = account.id === current?.id;
            const open = expanded === account.id;
            // Removing the last administrator locks everybody out of the admin
            // area, so the control is disabled rather than left to fail.
            const lastAdmin = account.role === 'admin' && account.is_active && admins <= 1;

            return (
              <Card
                key={account.id}
                title={
                  <span className="flex flex-wrap items-center gap-2">
                    {account.username}
                    <Badge tone={account.role === 'admin' ? 'warning' : 'neutral'}>
                      {account.role}
                    </Badge>
                    <Badge tone="info">{account.auth_source}</Badge>
                    {account.is_active ? null : (
                      <Badge tone="danger">{strings.common.disabled}</Badge>
                    )}
                    {account.mfa_enabled ? (
                      <Badge tone="success">{strings.usersPage.n2fa}</Badge>
                    ) : null}
                    {account.must_change_password ? (
                      <Badge tone="warning">{strings.usersPage.passwordChangeDue}</Badge>
                    ) : null}
                    {isSelf ? <Badge tone="primary">{strings.usersPage.you}</Badge> : null}
                  </span>
                }
                description={
                  [
                    account.display_name,
                    account.email,
                    account.groups.length
                      ? fill(strings.usersPage.groupsGroups, { groups: account.groups.join(', ') })
                      : strings.usersPage.noGroup,
                    account.last_login_at
                      ? fill(strings.usersPage.lastSignInLastloginat, {
                          lastloginat: formatRelative(account.last_login_at),
                        })
                      : strings.usersPage.neverSignedIn,
                  ]
                    .filter(Boolean)
                    .join(' · ') || undefined
                }
                actions={
                  <Button onClick={() => setParam('open', open ? '' : account.id)}>
                    {open ? strings.common.close : strings.usersPage.manage}
                  </Button>
                }
              >
                {open ? (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field label={strings.usersPage.role} htmlFor={`role-${account.id}`}>
                        <Select
                          id={`role-${account.id}`}
                          value={account.role}
                          disabled={lastAdmin || updateMutation.isPending}
                          onChange={(event) =>
                            updateMutation.mutate({
                              id: account.id,
                              patch: { role: event.target.value as Role },
                            })
                          }
                        >
                          {ROLES.map((entry) => (
                            <option key={entry} value={entry}>
                              {entry}
                            </option>
                          ))}
                        </Select>
                      </Field>
                      <Field label={strings.common.state} htmlFor={`active-${account.id}`}>
                        <label className="flex items-center gap-2 text-sm">
                          <input
                            id={`active-${account.id}`}
                            type="checkbox"
                            className="h-4 w-4"
                            checked={account.is_active}
                            disabled={isSelf || lastAdmin || updateMutation.isPending}
                            onChange={(event) =>
                              updateMutation.mutate({
                                id: account.id,
                                patch: { is_active: event.target.checked },
                              })
                            }
                          />
                          {account.is_active ? strings.usersPage.active : strings.common.disabled}
                        </label>
                      </Field>
                    </div>

                    {lastAdmin ? (
                      <p className="text-xs text-muted">
                        {strings.usersPage.thisIsTheOnlyActiveAdministratorSo}
                      </p>
                    ) : null}

                    <GroupPicker
                      account={account}
                      groups={groups}
                      saving={groupsMutation.isPending}
                      onSave={(groupIds) => groupsMutation.mutate({ id: account.id, groupIds })}
                    />
                    {account.auth_source !== 'local' ? (
                      <p className="text-xs text-muted">
                        {fill(strings.usersPage.thisIdentityComesFromAuthsourceWhen, {
                          authsource: account.auth_source,
                        })}
                      </p>
                    ) : null}

                    <div className="flex flex-wrap gap-2">
                      {account.auth_source === 'local' ? (
                        <Button
                          loading={resetMutation.isPending}
                          onClick={() => {
                            if (
                              window.confirm(
                                fill(strings.usersPage.resetThePasswordOfUsername, {
                                  username: account.username,
                                }),
                              )
                            ) {
                              resetMutation.mutate(account.id);
                            }
                          }}
                          icon={<KeyRound className="h-4 w-4" aria-hidden />}
                        >
                          {strings.usersPage.resetThePassword}
                        </Button>
                      ) : null}
                      {account.mfa_enabled ? (
                        <Button
                          loading={clearMfaMutation.isPending}
                          onClick={() => {
                            if (
                              window.confirm(
                                fill(strings.usersPage.clearTheAuthenticatorOfUsernameThey, {
                                  username: account.username,
                                }),
                              )
                            ) {
                              clearMfaMutation.mutate(account.id);
                            }
                          }}
                          icon={<ShieldOff className="h-4 w-4" aria-hidden />}
                        >
                          {strings.usersPage.clearTwoFactor}
                        </Button>
                      ) : null}
                      <Button
                        variant="danger"
                        disabled={isSelf || lastAdmin}
                        loading={deleteMutation.isPending}
                        onClick={() => {
                          if (
                            window.confirm(
                              fill(strings.usersPage.deleteUsernameTheirJobsStayInThe, {
                                username: account.username,
                              }),
                            )
                          ) {
                            deleteMutation.mutate(account.id);
                          }
                        }}
                        icon={<Trash2 className="h-4 w-4" aria-hidden />}
                      >
                        {strings.common.delete}
                      </Button>
                    </div>

                    <p className="text-xs text-muted">
                      {fill(strings.usersPage.createdCreatedat, {
                        createdat: formatDateTime(account.created_at),
                      })}
                    </p>
                  </div>
                ) : null}
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
