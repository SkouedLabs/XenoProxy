/** Which plugins are not working, read from what analysts actually ran. */

import { CircleCheck, RefreshCw, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, EmptyState, ErrorBanner, Segmented, Skeleton, Stat } from '@/components/ui';
import { formatDateTime, formatRelative } from '@/lib/format';
import type { PluginAlert, PluginAlertKind } from '../api';
import { DEFAULT_ALERT_DAYS, usePluginAlerts } from '../usePluginAlerts';

type Period = '1' | '7' | '30';

const KIND_LABEL: Record<PluginAlertKind, string> = {
  missing_credentials: 'Credential missing',
  credentials: 'Credential refused',
  quota: 'Quota reached',
  failing: 'Failing',
  health_probe: 'Health probe failed',
};

/** What to do about it, in the order an administrator would try. */
const KIND_ACTION: Record<PluginAlertKind, string> = {
  missing_credentials: 'Add the credential in Plugins & keys, or disable the source.',
  credentials: 'Check the key at the provider, renew it if needed, then store it again in Plugins & keys.',
  quota: 'Wait for the quota to reset, lower the usage, or switch to a paid key.',
  failing: 'Open the failing job to read the full error; the provider may be down or unreachable.',
  health_probe: 'Run the probe again from Plugins & keys once the cause is fixed.',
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
          {alert.failures} failure{alert.failures === 1 ? '' : 's'} out of {alert.runs} run
          {alert.runs === 1 ? '' : 's'}, in {alert.jobs} job{alert.jobs === 1 ? '' : 's'}.
          {alert.last_job_id ? (
            <>
              {' '}
              <Link to={`/jobs/${alert.last_job_id}`} className="text-primary hover:underline">
                Open the latest failing job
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
        breadcrumb={['Administration', 'Plugin alerts']}
        title="Plugin alerts"
        description="Sources that are not working, read from the analyses people actually ran. An alert clears itself as soon as the source succeeds again."
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void query.refetch()}
            loading={query.isFetching}
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden />}
          >
            Refresh
          </Button>
        }
      />

      <Card>
        <div className="flex flex-wrap items-center gap-4">
          <Segmented<Period>
            label="Analyses read"
            value={period}
            onChange={setPeriod}
            options={[
              { value: '1', label: '24 hours' },
              { value: '7', label: '7 days' },
              { value: '30', label: '30 days' },
            ]}
          />
          <p className="text-xs text-muted">
            API: <code className="font-mono">GET /api/v1/admin/plugin-alerts?days={period}</code>
          </p>
        </div>
      </Card>

      {query.isError ? (
        <ErrorBanner
          message={
            query.error instanceof Error ? query.error.message : 'The alerts could not be loaded.'
          }
          onRetry={() => void query.refetch()}
        />
      ) : null}

      {query.isLoading ? (
        <Skeleton className="h-48 w-full" />
      ) : data ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3">
            <Stat label="Alerts" value={data.total} tone={data.total > 0 ? 'warning' : 'neutral'} />
            <Stat
              label="Critical"
              value={data.critical}
              hint="Credentials missing or refused"
              tone={data.critical > 0 ? 'danger' : 'neutral'}
            />
          </div>

          <Card className="min-w-0" bodyClassName="p-0">
            {data.items.length === 0 ? (
              <EmptyState
                icon={<CircleCheck className="h-6 w-6" aria-hidden />}
                title="No plugin problem detected"
                description={`Every enabled source that ran in the last ${data.days} day${data.days === 1 ? '' : 's'} is working. Sources nobody ran are not checked.`}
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
