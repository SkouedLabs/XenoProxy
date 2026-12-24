/** Which plugins are not working, read from what analysts actually ran. */

import { CircleCheck, RefreshCw, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Segmented,
  Skeleton,
  Stat,
} from '@/components/ui';
import { formatDateTime, formatRelative } from '@/lib/format';
import { fill, rich, strings } from '@/lib/i18n';
import type { PluginAlert, PluginAlertKind } from '../api';
import { DEFAULT_ALERT_DAYS, usePluginAlerts } from '../usePluginAlerts';

type Period = '1' | '7' | '30';

const KIND_LABEL: Record<PluginAlertKind, string> = {
  missing_credentials: strings.pluginAlertsPage.credentialMissing,
  credentials: strings.pluginAlertsPage.credentialRefused,
  quota: strings.pluginAlertsPage.quotaReached,
  failing: strings.pluginAlertsPage.failing,
  health_probe: strings.pluginAlertsPage.healthProbeFailed,
};

/** What to do about it, in the order an administrator would try. */
const KIND_ACTION: Record<PluginAlertKind, string> = {
  missing_credentials: strings.pluginAlertsPage.addTheCredentialInPluginsKeysOr,
  credentials: strings.pluginAlertsPage.checkTheKeyAtTheProviderRenewItIf,
  quota: strings.pluginAlertsPage.waitForTheQuotaToResetLowerTheUsage,
  failing: strings.pluginAlertsPage.openTheFailingJobToReadTheFullError,
  health_probe: strings.pluginAlertsPage.runTheProbeAgainFromPluginsKeysOnce,
};

function AlertRow({ alert }: { alert: PluginAlert }) {
  const critical = alert.severity === 'critical';
  return (
    <li className="min-w-0 px-4 py-3.5">
      <div className="flex flex-wrap items-center gap-2">
        <TriangleAlert
          className={critical ? 'h-4 w-4 text-danger' : 'h-4 w-4 text-warning'}
          aria-hidden
        />
        <Link to="/admin/plugins" className="font-medium hover:underline">
          {alert.label}
        </Link>
        <Badge tone={critical ? 'danger' : 'warning'}>{KIND_LABEL[alert.kind]}</Badge>
        <Badge>{alert.plugin_type}</Badge>
        {alert.last_seen ? (
          <span className="text-xs text-muted" title={formatDateTime(alert.last_seen)}>
            {formatRelative(alert.last_seen)}
          </span>
        ) : null}
      </div>

      <p className="mt-1.5 text-sm text-muted">{alert.message}</p>

      {alert.failures > 0 ? (
        <p className="mt-1 text-xs text-muted">
          {fill(
            alert.failures === 1
              ? alert.runs === 1
                ? alert.jobs === 1
                  ? strings.pluginAlertsPage.failuresFailureOutOfRunsRunInJobsJob
                  : strings.pluginAlertsPage.failuresFailureOutOfRunsRunInJobs
                : alert.jobs === 1
                  ? strings.pluginAlertsPage.failuresFailureOutOfRunsRunsInJobs
                  : strings.pluginAlertsPage.failuresFailureOutOfRunsRunsInJobs2
              : alert.runs === 1
                ? alert.jobs === 1
                  ? strings.pluginAlertsPage.failuresFailuresOutOfRunsRunInJobs
                  : strings.pluginAlertsPage.failuresFailuresOutOfRunsRunInJobs2
                : alert.jobs === 1
                  ? strings.pluginAlertsPage.failuresFailuresOutOfRunsRunsInJobs
                  : strings.pluginAlertsPage.failuresFailuresOutOfRunsRunsInJobs2,
            { failures: alert.failures, runs: alert.runs, jobs: alert.jobs },
          )}
          {alert.last_job_id ? (
            <>
              {' '}
              <Link to={`/jobs/${alert.last_job_id}`} className="text-primary underline">
                {strings.pluginAlertsPage.openTheLatestFailingJob}
              </Link>
            </>
          ) : null}
        </p>
      ) : null}

      {alert.last_error ? (
        <code className="mt-2 block max-w-full rounded-md border border-border bg-surface-sunken px-2.5 py-1.5 font-mono text-xs [overflow-wrap:anywhere]">
          {alert.last_error}
        </code>
      ) : null}

      <p className="mt-2 text-xs text-faint">{KIND_ACTION[alert.kind]}</p>
    </li>
  );
}

export function PluginAlertsPage() {
  const [period, setPeriod] = useState<Period>(String(DEFAULT_ALERT_DAYS) as Period);
  const query = usePluginAlerts(true, Number(period));
  const data = query.data;

  return (
    <div className="space-y-5">
      <PageHeader
        breadcrumb={[strings.common.administration, strings.pluginAlertsPage.pluginAlerts]}
        title={strings.pluginAlertsPage.pluginAlerts}
        description={strings.pluginAlertsPage.sourcesThatAreNotWorkingReadFromThe}
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void query.refetch()}
            loading={query.isFetching}
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden />}
          >
            {strings.common.refresh}
          </Button>
        }
      />

      <Card>
        <div className="flex flex-wrap items-center gap-4">
          <Segmented<Period>
            label={strings.pluginAlertsPage.analysesRead}
            value={period}
            onChange={setPeriod}
            options={[
              { value: '1', label: strings.pluginAlertsPage.n24Hours },
              { value: '7', label: strings.common.n7Days },
              { value: '30', label: strings.common.n30Days },
            ]}
          />
          <p className="text-xs text-muted">
            {rich(strings.pluginAlertsPage.apiCode, {
              code: (
                <code className="font-mono">GET /api/v1/admin/plugin-alerts?days={period}</code>
              ),
            })}
          </p>
        </div>
      </Card>

      {query.isError ? (
        <ErrorBanner
          message={
            query.error instanceof Error
              ? query.error.message
              : strings.pluginAlertsPage.theAlertsCouldNotBeLoaded
          }
          onRetry={() => void query.refetch()}
        />
      ) : null}

      {query.isLoading ? (
        <Skeleton className="h-48 w-full" />
      ) : data ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3">
            <Stat
              label={strings.pluginAlertsPage.alerts}
              value={data.total}
              tone={data.total > 0 ? 'warning' : 'neutral'}
            />
            <Stat
              label={strings.pluginAlertsPage.critical}
              value={data.critical}
              hint={strings.pluginAlertsPage.credentialsMissingOrRefused}
              tone={data.critical > 0 ? 'danger' : 'neutral'}
            />
          </div>

          <Card className="min-w-0" bodyClassName="p-0">
            {data.items.length === 0 ? (
              <EmptyState
                icon={<CircleCheck className="h-6 w-6" aria-hidden />}
                title={strings.pluginAlertsPage.noPluginProblemDetected}
                description={fill(
                  data.days === 1
                    ? strings.pluginAlertsPage.everyEnabledSourceThatRanInTheLast
                    : strings.pluginAlertsPage.everyEnabledSourceThatRanInTheLast2,
                  { days: data.days },
                )}
              />
            ) : (
              <ul className="divide-y divide-border-subtle">
                {data.items.map((alert) => (
                  <AlertRow key={`${alert.plugin}-${alert.kind}`} alert={alert} />
                ))}
              </ul>
            )}
          </Card>
        </>
      ) : null}
    </div>
  );
}
