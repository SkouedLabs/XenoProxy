/**
 * Groups: membership, the two-factor demand, and the directory mapping.
 *
 * A group is also where an identity provider's groups land. The mapping is
 * worth trying before trusting it — a wrong one that grants administration is
 * not something to discover by watching who gets in — so the page can resolve
 * a set of provider group names without anybody signing in.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Cloud, HardDrive, Plus, Trash2, Users } from 'lucide-react';
import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Field, Input, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { GroupRecord } from '@/lib/types';
import { adminApi, type GroupPayload } from '../api';

const EMPTY: GroupPayload = {
  name: '',
  description: '',
  is_default: false,
  require_mfa: false,
  external_names: [],
  grants_admin: false,
};

function GroupForm({
  initial,
  onCancel,
  onSubmit,
  submitting,
}: {
  initial: GroupPayload;
  onCancel: () => void;
  onSubmit: (payload: GroupPayload) => void;
  submitting: boolean;
}) {
  const [draft, setDraft] = useState<GroupPayload>(initial);
  const [names, setNames] = useState(initial.external_names.join('\n'));

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit({
          ...draft,
          external_names: names
            .split('\n')
            .map((entry) => entry.trim())
            .filter(Boolean),
        });
      }}
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={strings.common.name} htmlFor="group-name" required>
          <Input
            id="group-name"
            autoFocus
            required
            maxLength={128}
            value={draft.name}
            onChange={(event) => setDraft({ ...draft, name: event.target.value })}
          />
        </Field>
        <Field label={strings.common.description} htmlFor="group-description">
          <Input
            id="group-description"
            maxLength={512}
            value={draft.description}
            onChange={(event) => setDraft({ ...draft, description: event.target.value })}
          />
        </Field>
      </div>

      <Field
        label={strings.groupsPage.namesInTheIdentityProviderOrThe}
        htmlFor="group-external"
        hint={strings.groupsPage.onePerLineAFullDistinguishedName}
      >
        <textarea
          id="group-external"
          rows={4}
          className="input font-mono text-xs"
          placeholder={strings.groupsPage.socAnalystsCnSocLeadsOuGroupsDc}
          value={names}
          onChange={(event) => setNames(event.target.value)}
        />
      </Field>

      <div className="mb-4 grid gap-2">
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4"
            checked={draft.is_default}
            onChange={(event) => setDraft({ ...draft, is_default: event.target.checked })}
          />
          <span>
            {strings.groupsPage.defaultGroup}
            <span className="mt-0.5 block text-xs text-muted">
              {strings.groupsPage.newAccountsJoinItAndSoDoesASignIn}
            </span>
          </span>
        </label>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4"
            checked={draft.require_mfa}
            onChange={(event) => setDraft({ ...draft, require_mfa: event.target.checked })}
          />
          <span>
            {strings.groupsPage.membersMustUseTwoFactor}
            <span className="mt-0.5 block text-xs text-muted">
              {strings.groupsPage.onTopOfTheInstanceWideRequirements}
            </span>
          </span>
        </label>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4"
            checked={draft.grants_admin}
            onChange={(event) => setDraft({ ...draft, grants_admin: event.target.checked })}
          />
          <span>
            {strings.groupsPage.membershipGrantsTheAdministratorRole}
            <span className="mt-0.5 block text-xs text-warning">
              {strings.groupsPage.anyoneTheProviderPutsInAMappedGroup}
            </span>
          </span>
        </label>
      </div>

      <div className="flex justify-end gap-2">
        <Button type="button" onClick={onCancel}>
          {strings.common.cancel}
        </Button>
        <Button type="submit" variant="primary" loading={submitting} disabled={!draft.name.trim()}>
          {strings.common.save}
        </Button>
      </div>
    </form>
  );
}

/**
 * Where a group's membership comes from.
 *
 * Nothing creates a group from a directory: every row is local, and a sign-in
 * matches the names a provider reports against the mappings a group carries.
 * So a group is only "from OIDC" once a sign-in has actually arrived through
 * it, which is what the backend stamps. A group carrying mappings that have
 * never matched is shown as waiting rather than as synchronised, because
 * claiming otherwise would hide a mapping that does not work.
 */
function SourceTag({ group }: { group: GroupRecord }) {
  if (group.matched_source && group.matched_source !== 'local') {
    return (
      <Badge
        tone="primary"
        title={fill(strings.groupsPage.lastSignInThroughThisGroupMatchedat, {
          matchedat: formatRelative(group.matched_at ?? ''),
        })}
      >
        <Cloud className="h-3 w-3" aria-hidden />
        {group.matched_source.toUpperCase()}
      </Badge>
    );
  }
  if ((group.external_names ?? []).length > 0) {
    return (
      <Badge tone="neutral" title={strings.groupsPage.mappedToDirectoryNamesButNoSignInHas}>
        <Cloud className="h-3 w-3" aria-hidden />
        {strings.groupsPage.mappedNeverMatched}
      </Badge>
    );
  }
  return (
    <Badge tone="neutral">
      <HardDrive className="h-3 w-3" aria-hidden />
      {strings.groupsPage.local}
    </Badge>
  );
}

export function GroupsPage() {
  const [params, setParams] = useSearchParams();
  const queryClient = useQueryClient();
  const toast = useToast();

  const editing = params.get('edit') ?? '';
  const creating = params.get('new') === '1';

  const query = useQuery({ queryKey: ['admin', 'groups'], queryFn: adminApi.groups });

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: ['admin', 'groups'] });
    void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] });
  }

  function reportError(title: string) {
    return (error: unknown) =>
      toast.error(
        title,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
  }

  const saveMutation = useMutation({
    mutationFn: (payload: GroupPayload) =>
      editing ? adminApi.updateGroup(editing, payload) : adminApi.createGroup(payload),
    onSuccess: (group) => {
      toast.success(fill(strings.groupsPage.nameSaved, { name: group.name }));
      setParam('edit', '');
      setParam('new', '');
      invalidate();
    },
    onError: reportError(strings.groupsPage.theGroupWasRefused),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => adminApi.deleteGroup(id),
    onSuccess: () => {
      toast.success(strings.groupsPage.groupDeleted);
      invalidate();
    },
    onError: reportError(strings.groupsPage.theGroupCouldNotBeDeleted),
  });

  const groups = query.data ?? [];
  const target = groups.find((group) => group.id === editing);

  function payloadOf(group: GroupRecord): GroupPayload {
    return {
      name: group.name,
      description: group.description,
      is_default: group.is_default,
      require_mfa: group.require_mfa,
      external_names: group.external_names ?? [],
      grants_admin: group.grants_admin,
    };
  }

  return (
    <div className="mx-auto max-w-5xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.common.groups]}
        title={strings.common.groups}
        description={strings.groupsPage.membershipDecidesWhoSeesAJobFromTlp}
        actions={
          <>
            <Badge>{fill(strings.groupsPage.countGroupS, { count: groups.length })}</Badge>
            <Button
              variant="primary"
              onClick={() => {
                setParam('edit', '');
                setParam('new', creating ? '' : '1');
              }}
              icon={<Plus className="h-4 w-4" aria-hidden />}
            >
              {strings.groupsPage.newGroup}
            </Button>
          </>
        }
      />

      {creating || target ? (
        <Card
          title={
            target
              ? fill(strings.groupsPage.editName, { name: target.name })
              : strings.groupsPage.newGroup
          }
          className="mb-4"
        >
          <GroupForm
            key={target?.id ?? 'new'}
            initial={target ? payloadOf(target) : EMPTY}
            submitting={saveMutation.isPending}
            onCancel={() => {
              setParam('edit', '');
              setParam('new', '');
            }}
            onSubmit={(payload) => saveMutation.mutate(payload)}
          />
        </Card>
      ) : null}

      {query.isLoading ? (
        <Skeleton className="h-48" />
      ) : query.error ? (
        <ErrorBanner
          message={
            query.error instanceof ApiError
              ? query.error.message
              : strings.groupsPage.theGroupsCouldNotBeLoaded
          }
          onRetry={() => void query.refetch()}
        />
      ) : (
        <div className="space-y-2">
          {groups.map((group) => (
            <Card
              key={group.id}
              title={
                <span className="flex flex-wrap items-center gap-2">
                  {group.name}
                  <SourceTag group={group} />
                  {group.is_default ? (
                    <Badge tone="info">{strings.groupsPage.default}</Badge>
                  ) : null}
                  {group.grants_admin ? (
                    <Badge tone="warning">{strings.groupsPage.grantsAdmin}</Badge>
                  ) : null}
                  {group.require_mfa ? (
                    <Badge tone="success">{strings.groupsPage.n2faRequired}</Badge>
                  ) : null}
                </span>
              }
              description={group.description || undefined}
              actions={
                <>
                  <Button
                    onClick={() => {
                      setParam('new', '');
                      setParam('edit', group.id);
                    }}
                  >
                    {strings.common.edit}
                  </Button>
                  <Button
                    variant="danger"
                    aria-label={fill(strings.groupsPage.deleteTheGroupName, { name: group.name })}
                    loading={deleteMutation.isPending}
                    onClick={() => {
                      if (
                        window.confirm(
                          fill(strings.groupsPage.deleteTheGroupNameItsMembercount, {
                            name: group.name,
                            membercount: group.member_count,
                          }),
                        )
                      ) {
                        deleteMutation.mutate(group.id);
                      }
                    }}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                  />
                </>
              }
            >
              <p className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <Users className="h-3.5 w-3.5" aria-hidden />
                {fill(strings.groupsPage.membercountMemberSMembers, {
                  membercount: group.member_count,
                  members:
                    group.members.length > 0 ? `: ${group.members.slice(0, 12).join(', ')}` : '',
                })}
              </p>
              {(group.external_names ?? []).length > 0 ? (
                <p className="mt-2 flex flex-wrap items-center gap-1 text-xs text-muted">
                  {strings.groupsPage.mappedFrom}
                  {group.external_names.map((name) => (
                    <code key={name} className="rounded bg-surface-sunken px-1.5 py-0.5">
                      {name}
                    </code>
                  ))}
                </p>
              ) : null}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
