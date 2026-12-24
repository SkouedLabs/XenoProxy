/** Personal settings: password, own provider accounts, and API tokens. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, KeyRound, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { PageHeader } from '@/app/AppShell';
import { useAuth } from '@/app/auth-context';
import { Badge, Button, Card, ErrorBanner, Field, Input, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError, api } from '@/lib/api-client';
import { formatDateTime, formatRelative } from '@/lib/format';
import type { ApiKey, ApiKeyCreated } from '@/lib/types';
import { MfaPanel } from '../components/MfaPanel';
import { PersonalDataPanel } from '@/features/auth/components/PersonalDataPanel';
import { SessionsPanel } from '@/features/auth/components/SessionsPanel';
import { fill, strings } from '@/lib/i18n';
import { MyPluginCredentials } from '../components/MyPluginCredentials';

/** What a new token may do unless the user widens it: everyday work, never administration. */
const EVERYDAY_SCOPES = [
  'analyzers:read',
  'jobs:export',
  'jobs:read',
  'jobs:tag',
  'jobs:write',
  'playbooks:read',
];

export function SettingsPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const toast = useToast();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [keyName, setKeyName] = useState('');
  const [keyScopes, setKeyScopes] = useState<string[]>(EVERYDAY_SCOPES);
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  // The server never lets a token manage tokens, so the scope is not offered.
  const grantableScopes = (user?.permissions ?? [])
    .filter((permission) => permission !== 'keys:manage')
    .sort();
  const chosenScopes = keyScopes.filter((scope) => grantableScopes.includes(scope));

  const keysQuery = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => api.get<ApiKey[]>('/auth/api-keys'),
  });

  const passwordMutation = useMutation({
    mutationFn: () =>
      api.post<{ message: string }>('/auth/password', {
        current_password: currentPassword,
        new_password: newPassword,
      }),
    onSuccess: (response) => {
      toast.success(response.message);
      setCurrentPassword('');
      setNewPassword('');
      void queryClient.invalidateQueries({ queryKey: ['auth', 'me'] });
    },
    onError: (error) => {
      toast.error(
        strings.settingsPage.thePasswordWasNotChanged,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const createKeyMutation = useMutation({
    mutationFn: () =>
      api.post<ApiKeyCreated>('/auth/api-keys', {
        name: keyName,
        days_valid: 365,
        scopes: chosenScopes,
      }),
    onSuccess: (key) => {
      setCreatedToken(key.token);
      setKeyName('');
      setKeyScopes(EVERYDAY_SCOPES);
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
    onError: (error) => {
      toast.error(
        strings.settingsPage.theTokenCouldNotBeCreated,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const revokeKeyMutation = useMutation({
    mutationFn: (id: string) => api.delete<{ message: string }>(`/auth/api-keys/${id}`),
    onSuccess: () => {
      toast.success(strings.settingsPage.theTokenHasBeenRevoked);
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
    onError: (error) => {
      toast.error(
        strings.settingsPage.theTokenCouldNotBeRevoked,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.settingsPage.myAccess]}
        title={strings.settingsPage.myAccess}
        description={strings.settingsPage.yourPasswordAndThePersonalTokensThat}
      />

      {user?.must_change_password ? (
        <div className="mb-4">
          <ErrorBanner message={strings.settingsPage.theInitialPasswordMustBeChanged} />
        </div>
      ) : null}

      <Card title={strings.common.password} className="mb-4">
        {user?.auth_source === 'local' ? (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              passwordMutation.mutate();
            }}
          >
            <Field label={strings.settingsPage.currentPassword} htmlFor="current-password" required>
              <Input
                id="current-password"
                type="password"
                autoComplete="current-password"
                required
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
              />
            </Field>
            <Field
              label={strings.settingsPage.newPassword}
              htmlFor="new-password"
              required
              hint={strings.settingsPage.atLeast12CharactersPassphrasesAre}
            >
              <Input
                id="new-password"
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={128}
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
              />
            </Field>
            <Button
              type="submit"
              variant="primary"
              loading={passwordMutation.isPending}
              disabled={newPassword.length < 12 || currentPassword.length === 0}
            >
              {strings.settingsPage.changeThePassword}
            </Button>
          </form>
        ) : (
          <p className="text-sm text-muted">
            {strings.settingsPage.thisAccountIsManagedByTheIdentity}
          </p>
        )}
      </Card>

      <MfaPanel />

      <MyPluginCredentials />

      <Card
        title={strings.settingsPage.apiTokens}
        description={strings.settingsPage.useTheTokenAsAnAuthorizationBearer}
        className="mb-4"
      >
        {createdToken ? (
          <div className="mb-4 rounded-lg border border-warning-border bg-warning-soft p-3">
            <p className="text-sm font-medium">
              {strings.settingsPage.copyThisTokenNowItIsShownOnlyOnce}
            </p>
            <div className="mt-2 flex items-center gap-2">
              <code className="min-w-0 flex-1 overflow-x-auto rounded bg-surface-sunken p-2 font-mono text-xs">
                {createdToken}
              </code>
              <Button
                onClick={() => {
                  void navigator.clipboard.writeText(createdToken);
                  toast.success(strings.settingsPage.tokenCopiedToTheClipboard);
                }}
                icon={<Copy className="h-4 w-4" aria-hidden />}
              >
                {strings.common.copy}
              </Button>
            </div>
            <Button variant="ghost" className="mt-2" onClick={() => setCreatedToken(null)}>
              {strings.settingsPage.iHaveStoredIt}
            </Button>
          </div>
        ) : null}

        <form
          className="mb-4 flex flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            createKeyMutation.mutate();
          }}
        >
          <div className="min-w-[220px] flex-1">
            <label className="field-label" htmlFor="key-name">
              {strings.settingsPage.tokenName}
            </label>
            <Input
              id="key-name"
              value={keyName}
              maxLength={128}
              placeholder={strings.settingsPage.enrichmentScript}
              onChange={(event) => setKeyName(event.target.value)}
            />
          </div>
          <Button
            type="submit"
            variant="primary"
            disabled={!keyName.trim() || chosenScopes.length === 0}
            loading={createKeyMutation.isPending}
            icon={<Plus className="h-4 w-4" aria-hidden />}
          >
            {strings.common.create}
          </Button>
          <fieldset className="w-full">
            <legend className="field-label">{strings.settingsPage.scopes}</legend>
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              {grantableScopes.map((scope) => (
                <label key={scope} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={chosenScopes.includes(scope)}
                    onChange={(event) =>
                      setKeyScopes(
                        event.target.checked
                          ? [...chosenScopes, scope]
                          : chosenScopes.filter((chosen) => chosen !== scope),
                      )
                    }
                  />
                  {scope}
                </label>
              ))}
            </div>
          </fieldset>
        </form>

        {keysQuery.isLoading ? (
          <Skeleton className="h-20" />
        ) : (keysQuery.data ?? []).length === 0 ? (
          <p className="text-sm text-muted">{strings.settingsPage.noTokenYet}</p>
        ) : (
          <ul className="divide-y divide-border">
            {(keysQuery.data ?? []).map((key) => (
              <li key={key.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div>
                  <p className="flex items-center gap-2 text-sm font-medium">
                    <KeyRound className="h-3.5 w-3.5 text-muted" aria-hidden />
                    {key.name}
                    {key.revoked ? (
                      <Badge tone="danger">{strings.settingsPage.revoked}</Badge>
                    ) : null}
                  </p>
                  <p className="mt-0.5 text-xs text-muted">
                    {fill(strings.settingsPage.prefixCreatedCreatedatLastUsed, {
                      prefix: key.prefix,
                      createdat: formatDateTime(key.created_at),
                      lastusedat: formatRelative(key.last_used_at),
                    })}
                    {key.expires_at
                      ? fill(strings.settingsPage.expiresExpiresat, {
                          expiresat: formatDateTime(key.expires_at),
                        })
                      : null}
                  </p>
                  <p className="mt-0.5 text-xs text-muted">{key.scopes.join(', ')}</p>
                </div>
                {key.revoked ? null : (
                  <Button
                    variant="danger"
                    aria-label={fill(strings.settingsPage.revokeTheTokenName, { name: key.name })}
                    loading={revokeKeyMutation.isPending}
                    onClick={() => {
                      if (
                        window.confirm(
                          fill(strings.settingsPage.revokeTheTokenName2, { name: key.name }),
                        )
                      ) {
                        revokeKeyMutation.mutate(key.id);
                      }
                    }}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                  />
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>

      <SessionsPanel />
      <PersonalDataPanel />
    </div>
  );
}
