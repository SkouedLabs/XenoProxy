/** Usage statistics of the whole instance, over a chosen period. */

import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';

import { PageHeader } from '@/app/AppShell';
import {
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Field,
  Input,
  Segmented,
  Skeleton,
  Stat,
} from '@/components/ui';
import { fill, rich, strings } from '@/lib/i18n';
import { formatDateTime } from '@/lib/format';
import { adminApi, type UsageShare, type UsageStats } from '../api';

type Preset = '1h' | '24h' | '7d' | '30d' | 'custom';

const PRESET_HOURS: Record<Exclude<Preset, 'custom'>, number> = {
  '1h': 1,
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
};

const percent = (ratio: number) => `${(ratio * 100).toFixed(1)} %`;

/** `datetime-local` has no zone: it is read in the browser's, then sent as UTC. */
function localToIso(value: string): string | null {
  if (!value) return null;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

/** Verdict bars use the verdict colours; the other breakdowns use the accent. */
const VERDICT_BAR: Record<string, string> = {
  malicious: 'bg-verdict-malicious',
  suspicious: 'bg-verdict-suspicious',
  clean: 'bg-verdict-clean',
  unknown: 'bg-verdict-unknown',
};

function Bars({
  rows,
  empty,
  colorOf,
}: {
  rows: UsageShare[];
  empty: string;
  colorOf?: (key: string) => string;
}) {
  if (rows.length === 0) return <p className="text-sm text-muted">{empty}</p>;
  return (
    <ul className="space-y-2">
      {rows.map((row) => (
        <li key={row.key}>
          <div className="flex items-baseline justify-between gap-3 text-sm">
            <span className="truncate font-medium" title={row.key}>
              {row.key}
            </span>
            <span className="shrink-0 tabular-nums text-muted">
              {row.count} · {percent(row.share)}
            </span>
          </div>
          <div className="mt-1 h-1.5 overflow-hidden rounded-sm bg-surface-sunken">
            <div
              className={`h-full rounded-sm ${colorOf ? colorOf(row.key) : 'bg-primary'}`}
              style={{ width: `${Math.max(row.share * 100, 1)}%` }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

/** Analyzer runs as horizontal bars, split into runs served from the cache and live runs. */
type UsageProvider = UsageStats['providers'][number];

function SourcesBars({ rows }: { rows: UsageProvider[] }) {
  const ordered = [...rows].filter((row) => row.runs > 0).sort((a, b) => b.runs - a.runs);
  if (ordered.length === 0)
    return <p className="text-sm text-muted">{strings.usagePage.noSourceRanInThisPeriod}</p>;
  const peak = Math.max(...ordered.map((row) => row.runs));
  return (
    <div>
      <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
        <li className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-primary" aria-hidden />
          {strings.usagePage.fromCache}
        </li>
        <li className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-info" aria-hidden />
          {strings.usagePage.live}
        </li>
      </ul>
      <ul className="space-y-2.5">
        {ordered.map((row) => {
          const cached = Math.min(row.cache_hits, row.runs);
          const live = row.runs - cached;
          const width = (row.runs / peak) * 100;
          return (
            <li key={`${row.plugin_type}:${row.plugin}`}>
              <div className="flex items-baseline justify-between gap-3 text-sm">
                <span className="truncate" title={`${row.plugin} ${row.plugin_type}`}>
                  <span className="font-medium">{row.plugin}</span>
                  <span className="ml-2 text-xs text-muted">{row.plugin_type}</span>
                </span>
                <span className="shrink-0 tabular-nums text-muted">
                  {fill(strings.usagePage.runsRunsCacheratioCached, {
                    runs: row.runs,
                    cacheratio: percent(row.cache_ratio),
                  })}
                  {row.failures > 0 ? (
                    <span className="ml-2 text-danger">
                      {fill(strings.usagePage.failuresFailed, { failures: row.failures })}
                    </span>
                  ) : null}
                </span>
              </div>
              <div
                className="mt-1 flex h-1.5 overflow-hidden rounded-sm bg-surface-sunken"
                style={{ width: `${Math.max(width, 1)}%` }}
                title={fill(strings.usagePage.pluginCachedFromCacheLiveLive, {
                  plugin: row.plugin,
                  cached,
                  live,
                })}
              >
                <div
                  className="h-full bg-primary"
                  style={{ width: `${(cached / row.runs) * 100}%` }}
                />
                <div className="h-full bg-info" style={{ width: `${(live / row.runs) * 100}%` }} />
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

const VERDICT_ORDER = ['malicious', 'suspicious', 'clean', 'unknown'] as const;
const VERDICT_LABEL: Record<string, string> = strings.verdict;

/** Jobs per period, stacked by verdict; the colours match the verdict badges. */
function Timeline({ data }: { data: UsageStats }) {
  const peak = Math.max(1, ...data.timeline.map((point) => point.jobs));
  const granularity = data.period.granularity === 'hour' ? 'hour' : 'day';
  const formatBucket = (value: string) =>
    new Date(value).toLocaleString(undefined, {
      ...(granularity === 'hour' ? { hour: '2-digit', minute: '2-digit' } : {}),
      day: '2-digit',
      month: 'short',
    });
  return (
    <div>
      <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
        {VERDICT_ORDER.map((verdict) => (
          <li key={verdict} className="flex items-center gap-1.5">
            <span className={`h-2.5 w-2.5 rounded-sm ${VERDICT_BAR[verdict]}`} aria-hidden />
            {VERDICT_LABEL[verdict]}
          </li>
        ))}
      </ul>
      <div
        className="flex h-40 items-end gap-0.5 border-b border-border"
        role="img"
        aria-label={strings.usagePage.jobsOverThePeriodStackedByVerdict}
      >
        {data.timeline.map((point) => (
          <div
            key={point.bucket}
            className="flex h-full min-w-[2px] flex-1 flex-col items-center justify-end"
            title={fill(strings.usagePage.bucketJobsJobS, {
              bucket: formatBucket(point.bucket),
              jobs: point.jobs,
            })}
          >
            <div
              className="flex w-full max-w-[10px] flex-col-reverse overflow-hidden"
              style={{ height: `${(point.jobs / peak) * 100}%` }}
            >
              {VERDICT_ORDER.map((verdict) => {
                const count = point.verdicts[verdict] ?? 0;
                if (count === 0) return null;
                return (
                  <div
                    key={verdict}
                    className={VERDICT_BAR[verdict]}
                    style={{ height: `${(count / point.jobs) * 100}%` }}
                  />
                );
              })}
            </div>
          </div>
        ))}
      </div>
      <div className="mt-1 flex justify-between text-xs text-faint">
        <span>{data.timeline[0] ? formatBucket(data.timeline[0].bucket) : ''}</span>
        <span>
          {data.timeline.length > 0
            ? formatBucket(data.timeline[data.timeline.length - 1]!.bucket)
            : ''}
        </span>
      </div>
      <p className="mt-2 text-xs text-muted">
        {fill(strings.usagePage.oneColumnPerGranularityPeakPeakJobS, { granularity, peak })}
      </p>
    </div>
  );
}

export function UsagePage() {
  const [preset, setPreset] = useState<Preset>('24h');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [tick, setTick] = useState(0);

  const range = useMemo(() => {
    // `tick` forces a new "now" when the analyst refreshes a relative window.
    void tick;
    if (preset === 'custom') {
      const since = localToIso(from);
      const until = localToIso(to);
      return since && until ? { since, until } : null;
    }
    const until = new Date();
    until.setSeconds(0, 0);
    const since = new Date(until.getTime() - PRESET_HOURS[preset] * 3_600_000);
    return { since: since.toISOString(), until: until.toISOString() };
  }, [preset, from, to, tick]);

  const invalidCustom = preset === 'custom' && range !== null && range.since >= range.until;

  const query = useQuery({
    queryKey: ['admin', 'usage', range?.since, range?.until],
    queryFn: () => adminApi.usage(range!.since, range!.until),
    enabled: range !== null && !invalidCustom,
  });
  const data = query.data;

  return (
    <div className="space-y-5">
      <PageHeader
        breadcrumb={[strings.common.administration, strings.usagePage.usage]}
        title={strings.usagePage.usage}
        description={strings.usagePage.whatTheInstanceDidOverAPeriodJobs}
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => (preset === 'custom' ? void query.refetch() : setTick((n) => n + 1))}
            loading={query.isFetching}
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden />}
          >
            {strings.common.refresh}
          </Button>
        }
      />

      <Card>
        <div className="flex flex-wrap items-end gap-4">
          <Segmented<Preset>
            label={strings.usagePage.period}
            value={preset}
            onChange={setPreset}
            options={[
              { value: '1h', label: strings.usagePage.lastHour },
              { value: '24h', label: strings.usagePage.n24Hours },
              { value: '7d', label: strings.common.n7Days },
              { value: '30d', label: strings.common.n30Days },
              { value: 'custom', label: strings.usagePage.custom },
            ]}
          />
          {preset === 'custom' ? (
            <>
              <Field label={strings.common.from} htmlFor="usage-from">
                <Input
                  id="usage-from"
                  type="datetime-local"
                  value={from}
                  onChange={(event) => setFrom(event.target.value)}
                />
              </Field>
              <Field label={strings.common.to} htmlFor="usage-to">
                <Input
                  id="usage-to"
                  type="datetime-local"
                  value={to}
                  onChange={(event) => setTo(event.target.value)}
                />
              </Field>
            </>
          ) : null}
        </div>
        {invalidCustom ? (
          <p className="mt-2 text-xs text-danger" role="alert">
            {strings.usagePage.theEndOfThePeriodMustBeAfterItsStart}
          </p>
        ) : null}
        {data ? (
          <p className="mt-3 text-xs text-muted">
            {rich(strings.usagePage.sinceUntilApiCode, {
              since: formatDateTime(data.period.since),
              until: formatDateTime(data.period.until),
              code: <code className="font-mono">GET /api/v1/admin/usage?since=…&amp;until=…</code>,
            })}
          </p>
        ) : null}
      </Card>

      {query.isError ? (
        <ErrorBanner
          message={
            query.error instanceof Error
              ? query.error.message
              : strings.usagePage.theStatisticsCouldNotBeLoaded
          }
          onRetry={() => void query.refetch()}
        />
      ) : null}

      {preset === 'custom' && range === null ? (
        <EmptyState
          title={strings.usagePage.pickAPeriod}
          description={strings.usagePage.chooseAStartAndAnEndDate}
        />
      ) : query.isLoading ? (
        <Skeleton className="h-48 w-full" />
      ) : data ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <Stat label={strings.common.jobs} value={data.totals.jobs} />
            <Stat label={strings.usagePage.files} value={data.totals.files} />
            <Stat label={strings.usagePage.observables} value={data.totals.observables} />
            <Stat label={strings.usagePage.analyzerRuns} value={data.totals.analyzer_runs} />
            <Stat
              label={strings.usagePage.cacheUsed}
              value={percent(data.totals.cache_ratio)}
              hint={fill(strings.usagePage.cachehitsOfAnalyzerrunsRuns, {
                cachehits: data.totals.cache_hits,
                analyzerruns: data.totals.analyzer_runs,
              })}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card title={strings.usagePage.jobsOverTime} className="lg:col-span-2">
              <Timeline data={data} />
            </Card>
            <Card title={strings.usagePage.byVerdict}>
              <Bars
                rows={data.by_verdict
                  .filter((row) => row.count > 0)
                  .sort((a, b) => b.count - a.count)}
                empty={strings.usagePage.noJobInThisPeriod}
                colorOf={(key) => VERDICT_BAR[key] ?? 'bg-verdict-unknown'}
              />
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title={strings.usagePage.byType}>
              <Bars rows={data.by_type} empty={strings.usagePage.noJobInThisPeriod} />
            </Card>
            <Card title={strings.usagePage.byOrigin}>
              <Bars rows={data.by_origin} empty={strings.usagePage.noJobInThisPeriod} />
            </Card>
          </div>

          <Card title={strings.usagePage.submissionsPerUser}>
            {data.by_user.length === 0 ? (
              <p className="text-sm text-muted">{strings.usagePage.noJobInThisPeriod}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="text-left text-xs text-muted">
                    <tr>
                      <th className="py-1.5 pr-4 font-medium">{strings.usagePage.user}</th>
                      <th className="py-1.5 pr-4 font-medium">{strings.common.jobs}</th>
                      <th className="py-1.5 pr-4 font-medium">{strings.usagePage.files}</th>
                      <th className="py-1.5 font-medium">{strings.common.share}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.by_user.map((row) => (
                      <tr key={row.user_id ?? row.name} className="border-t border-border">
                        <td className="py-1.5 pr-4">{row.name}</td>
                        <td className="py-1.5 pr-4 tabular-nums">{row.jobs}</td>
                        <td className="py-1.5 pr-4 tabular-nums">{row.files}</td>
                        <td className="py-1.5 tabular-nums">{percent(row.share)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card title={strings.usagePage.byAnalyzer}>
            <SourcesBars rows={data.providers} />
          </Card>
        </>
      ) : null}
    </div>
  );
}
