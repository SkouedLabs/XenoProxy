/** Admin page for the local YARA rulesets: pull a public one, switch it off, see what to mount.
 *
 * A pull runs in the worker (the API has no outbound route), so the page polls
 * while one is queued or running.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileCode2, Trash2 } from 'lucide-react';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError, api } from '@/lib/api-client';
import { fill, rich, strings } from '@/lib/i18n';
import type { YaraOverview } from '@/lib/types';

const KEY = ['admin', 'yara'];

export function YaraRulesPage() {
  const queryClient = useQueryClient();
  const toast = useToast();

  const query = useQuery({
    queryKey: KEY,
    queryFn: () => api.get<YaraOverview>('/admin/yara'),
    refetchInterval: (current) => {
      const state = current.state.data?.status.state;
      return state === 'queued' || state === 'running' ? 2000 : false;
    },
  });

  function onError(title: string) {
    return (error: unknown) =>
      toast.error(
        title,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
  }
  function onSuccess(data: YaraOverview) {
    queryClient.setQueryData(KEY, data);
  }

  const pull = useMutation({
    mutationFn: (id: string) => api.post<YaraOverview>(`/admin/yara/sources/${id}/pull`),
    onSuccess,
    onError: onError(strings.yaraRulesPage.thePullCouldNotBeStarted),
  });
  const toggle = useMutation({
    mutationFn: (input: { id: string; enabled: boolean }) =>
      api.put<YaraOverview>(`/admin/yara/sources/${input.id}/enabled?enabled=${input.enabled}`),
    onSuccess,
    onError: onError(strings.yaraRulesPage.theRulesetCouldNotBeChanged),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.delete<YaraOverview>(`/admin/yara/sources/${id}`),
    onSuccess,
    onError: onError(strings.yaraRulesPage.theRulesetCouldNotBeRemoved),
  });

  const data = query.data;
  const busy = data?.status.state === 'queued' || data?.status.state === 'running';

  return (
    <div className="mx-auto max-w-4xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.yaraRulesPage.yaraRules]}
        title={strings.yaraRulesPage.yaraRules}
        description={strings.yaraRulesPage.rulesetsForTheLocalYaraAnalyzerAlpha}
      />

      {query.isLoading ? (
        <Skeleton className="h-40" />
      ) : query.error || !data ? (
        <ErrorBanner
          message={
            query.error instanceof ApiError
              ? query.error.message
              : strings.yaraRulesPage.theRulesetsCouldNotBeLoaded
          }
          onRetry={() => void query.refetch()}
        />
      ) : (
        <>
          <Card
            title={strings.yaraRulesPage.yourOwnRules}
            description={strings.yaraRulesPage.putYarOrYaraFilesInTheCustomFolder}
            className="mb-4"
          >
            <p className="text-sm">
              <FileCode2 className="mr-1 inline h-4 w-4 text-primary" aria-hidden />
              {rich(strings.yaraRulesPage.customdirectoryCustomfilesFileS, {
                customdirectory: <code>{data.custom_directory}</code>,
                customfiles: data.custom_files,
              })}
            </p>
            <p className="mt-2 text-xs text-muted">
              {rich(strings.yaraRulesPage.toManageThemFromTheHostReplaceThe, {
                code: <code>yara_rules</code>,
                code2: <code>./yara-rules:{data.directory}</code>,
                code3: <code>custom/</code>,
              })}
            </p>
          </Card>

          {data.status.state === 'failed' ? (
            <div className="mb-4">
              <ErrorBanner
                message={fill(strings.yaraRulesPage.theLastPullSourceFailedError, {
                  source: String(data.status.source),
                  error: data.status.error ?? strings.yaraRulesPage.unknownError,
                })}
              />
            </div>
          ) : null}

          <Card
            title={strings.yaraRulesPage.publicRulesets}
            description={
              data.pull_enabled
                ? strings.yaraRulesPage.downloadedByTheWorkerTheArchive
                : strings.yaraRulesPage.pullingIsDisabledOnThisInstance
            }
          >
            <ul className="divide-y divide-border">
              {data.sources.map((source) => (
                <li key={source.id} className="py-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                        {source.label}
                        {source.pulled ? (
                          source.enabled ? (
                            <Badge tone="success">{strings.common.enabled}</Badge>
                          ) : (
                            <Badge>{strings.common.disabled}</Badge>
                          )
                        ) : (
                          <Badge>{strings.yaraRulesPage.notPulled}</Badge>
                        )}
                      </p>
                      <p className="mt-1 text-xs text-muted">{source.description}</p>
                      <p className="mt-1 text-xs text-muted">
                        {rich(strings.yaraRulesPage.licenceLicenceA, {
                          licence: source.licence,
                          a: (
                            <a
                              href={source.homepage}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="underline"
                            >
                              {strings.yaraRulesPage.source}
                            </a>
                          ),
                        })}
                      </p>
                      {source.pulled ? (
                        <p className="mt-1 text-xs text-muted">
                          {fill(strings.yaraRulesPage.filesFileSPulledValueCount, {
                            files: source.files,
                            value: source.pulled_at
                              ? new Date(source.pulled_at).toLocaleString('en-US')
                              : '',
                            count:
                              source.rejected.length > 0
                                ? fill(strings.yaraRulesPage.countFileSLeftOut, {
                                    count: source.rejected.length,
                                  })
                                : '',
                            archivesha256: source.archive_sha256
                              ? fill(strings.yaraRulesPage.sha256Archivesha256, {
                                  archivesha256: source.archive_sha256.slice(0, 12),
                                })
                              : '',
                          })}
                        </p>
                      ) : null}
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        icon={<Download className="h-4 w-4" aria-hidden />}
                        disabled={!data.pull_enabled || busy}
                        loading={busy && data.status.source === source.id}
                        onClick={() => pull.mutate(source.id)}
                      >
                        {source.pulled ? strings.yaraRulesPage.update : strings.yaraRulesPage.pull}
                      </Button>
                      {source.pulled ? (
                        <>
                          <Button
                            onClick={() =>
                              toggle.mutate({ id: source.id, enabled: !source.enabled })
                            }
                          >
                            {source.enabled
                              ? strings.yaraRulesPage.disable
                              : strings.yaraRulesPage.enable}
                          </Button>
                          <Button
                            aria-label={fill(strings.yaraRulesPage.removeLabel, {
                              label: source.label,
                            })}
                            icon={<Trash2 className="h-4 w-4" aria-hidden />}
                            onClick={() => remove.mutate(source.id)}
                          />
                        </>
                      ) : null}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          </Card>
        </>
      )}
    </div>
  );
}
