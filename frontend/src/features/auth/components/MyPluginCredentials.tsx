/**
 * The analyst's own plugin credentials and options.
 *
 * Only what a plugin marks as personal appears here. A shared team subscription
 * stays with the administrator, and nothing that would point a plugin at a
 * different endpoint is offered — that would turn this page into a way around
 * the instance's outbound policy.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Save, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { Badge, Button, Card, ErrorBanner, Input, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError, api } from '@/lib/api-client';
import { fill, strings } from '@/lib/i18n';
import type { MyPluginConfig } from '@/lib/types';

const QUERY_KEY = ['me', 'plugin-config'];

function CredentialRow({
  pluginName,
  pluginLabel,
  secretName,
  hint,
}: {
  pluginName: string;
  pluginLabel: string;
  secretName: string;
  hint: string | undefined;
}) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [value, setValue] = useState('');
  const inputId = `me-${pluginName}-${secretName}`;

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: QUERY_KEY });
  }

  const saveMutation = useMutation({
    mutationFn: () =>
      api.put<{ message: string; details: { hint?: string } }>(
        `/me/plugin-config/${pluginName}/secrets/${secretName}`,
        { value },
      ),
    onSuccess: (response) => {
      setValue('');
      toast.success(
        fill(strings.myPluginCredentials.yourPluginlabelCredentialIsSaved, { pluginLabel }),
        response.details?.hint
          ? fill(strings.myPluginCredentials.endsWithHint, { hint: response.details.hint })
          : undefined,
      );
      invalidate();
    },
    onError: (error) => {
      toast.error(
        strings.myPluginCredentials.theCredentialWasRefused,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () =>
      api.delete<{ message: string }>(`/me/plugin-config/${pluginName}/secrets/${secretName}`),
    onSuccess: (response) => {
      toast.success(strings.myPluginCredentials.yourCredentialIsDeleted, response.message);
      invalidate();
    },
    onError: (error) => {
      toast.error(
        strings.myPluginCredentials.theCredentialCouldNotBeDeleted,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  return (
    <div className="mb-3 rounded-lg border border-border p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-sm font-medium">
          <KeyRound className="h-3.5 w-3.5 text-muted" aria-hidden />
          {pluginLabel}
          <code className="rounded bg-surface-sunken px-1.5 py-0.5 text-xs">{secretName}</code>
        </span>
        {hint ? (
          <Badge
            tone="success"
            title={strings.myPluginCredentials.onlyTheLastFourCharactersAreEver}
          >
            {fill(strings.myPluginCredentials.yoursHint, { hint })}
          </Badge>
        ) : (
          <Badge tone="neutral">{strings.myPluginCredentials.usingTheTeamCredential}</Badge>
        )}
      </div>

      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-[220px] flex-1">
          <label className="sr-only" htmlFor={inputId}>
            {fill(strings.myPluginCredentials.yourPluginlabelSecretname, {
              pluginLabel,
              secretName,
            })}
          </label>
          <Input
            id={inputId}
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder={
              hint
                ? strings.myPluginCredentials.enterANewValueToReplaceIt
                : strings.myPluginCredentials.pasteYourOwnCredential
            }
            value={value}
            onChange={(event) => setValue(event.target.value)}
            maxLength={2048}
          />
        </div>
        <Button
          variant="primary"
          disabled={value.trim().length < 8}
          loading={saveMutation.isPending}
          onClick={() => saveMutation.mutate()}
          icon={<Save className="h-4 w-4" aria-hidden />}
        >
          {strings.common.save}
        </Button>
        {hint ? (
          <Button
            variant="danger"
            loading={deleteMutation.isPending}
            onClick={() => {
              if (
                window.confirm(
                  fill(strings.myPluginCredentials.deleteYourOwnPluginlabelCredential, {
                    pluginLabel,
                  }),
                )
              ) {
                deleteMutation.mutate();
              }
            }}
            icon={<Trash2 className="h-4 w-4" aria-hidden />}
            aria-label={fill(strings.myPluginCredentials.deleteYourOwnPluginlabelCredential2, {
              pluginLabel,
            })}
          />
        ) : null}
      </div>
    </div>
  );
}

export function MyPluginCredentials() {
  const query = useQuery({
    queryKey: QUERY_KEY,
    queryFn: () => api.get<MyPluginConfig>('/me/plugin-config'),
  });

  const entries = Object.entries(query.data?.overridable ?? {}).filter(
    ([, info]) => info.secrets.length > 0,
  );

  return (
    <Card
      title={strings.myPluginCredentials.myProviderAccounts}
      description={strings.myPluginCredentials.useYourOwnAccountWithAProvider}
      className="mb-4"
    >
      {query.isLoading ? (
        <Skeleton className="h-24" />
      ) : query.error ? (
        <ErrorBanner
          message={
            query.error instanceof ApiError
              ? query.error.message
              : strings.myPluginCredentials.yourProviderAccountsCouldNotBeLoaded
          }
          onRetry={() => void query.refetch()}
        />
      ) : entries.length === 0 ? (
        <p className="text-sm text-muted">
          {strings.myPluginCredentials.noSourceOnThisInstanceAllowsA}
        </p>
      ) : (
        entries.map(([pluginName, info]) =>
          info.secrets.map((secretName) => (
            <CredentialRow
              key={`${pluginName}-${secretName}`}
              pluginName={pluginName}
              pluginLabel={info.label}
              secretName={secretName}
              hint={query.data?.secret_hints?.[pluginName]?.[secretName]}
            />
          )),
        )
      )}
    </Card>
  );
}
