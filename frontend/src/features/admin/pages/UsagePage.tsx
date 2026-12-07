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
            <span className="truncate font-medium">{row.key}</span>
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
  if (ordered.length === 0) return <p className="text-sm text-muted">No source ran in this period.</p>;
  const peak = Math.max(...ordered.map((row) => row.runs));
  return (
    <div>
      <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
        <li className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-primary" aria-hidden />
          From cache
        </li>
        <li className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-info" aria-hidden />
          Live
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
                <span className="truncate">
                  <span className="font-medium">{row.plugin}</span>
                  <span className="ml-2 text-xs text-muted">{row.plugin_type}</span>
                </span>
                <span className="shrink-0 tabular-nums text-muted">
                  {row.runs} runs · {percent(row.cache_ratio)} cached
                  {row.failures > 0 ? (
                    <span className="ml-2 text-danger">{row.failures} failed</span>
                  ) : null}
                </span>
              </div>
              <div
                className="mt-1 flex h-1.5 overflow-hidden rounded-sm bg-surface-sunken"
                style={{ width: `${Math.max(width, 1)}%` }}
                title={`${row.plugin}: ${cached} from cache, ${live} live`}
              >
                <div className="h-full bg-primary" style={{ width: `${(cached / row.runs) * 100}%` }} />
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
const VERDICT_LABEL: Record<string, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  clean: 'Clean',
  unknown: 'Unknown',
};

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
        aria-label="Jobs over the period, stacked by verdict"
      >
        {data.timeline.map((point) => (
          <div
            key={point.bucket}
            className="flex h-full min-w-[2px] flex-1 flex-col items-center justify-end"
            title={`${formatBucket(point.bucket)}: ${point.jobs} job(s)`}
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
        One column per {granularity}; peak {peak} job(s).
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
        breadcrumb={['Administration', 'Usage']}
        title="Usage"
        description="What the instance did over a period: jobs, submitters, sources and cache."
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => (preset === 'custom' ? void query.refetch() : setTick((n) => n + 1))}
            loading={query.isFetching}
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden />}
          >
            Refresh
          </Button>
        }
      />

      <Card>
        <div className="flex flex-wrap items-end gap-4">
          <Segmented<Preset>
            label="Period"
            value={preset}
            onChange={setPreset}
            options={[
              { value: '1h', label: 'Last hour' },
              { value: '24h', label: '24 hours' },
              { value: '7d', label: '7 days' },
              { value: '30d', label: '30 days' },
              { value: 'custom', label: 'Custom' },
            ]}
          />
          {preset === 'custom' ? (
            <>
              <Field label="From" htmlFor="usage-from">
                <Input
                  id="usage-from"
                  type="datetime-local"
                  value={from}
                  onChange={(event) => setFrom(event.target.value)}
                />
              </Field>
              <Field label="To" htmlFor="usage-to">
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
            The end of the period must be after its start.
          </p>
        ) : null}
        {data ? (
          <p className="mt-3 text-xs text-muted">
            {formatDateTime(data.period.since)} → {formatDateTime(data.period.until)} · API:{' '}
            <code className="font-mono">GET /api/v1/admin/usage?since=…&amp;until=…</code>
          </p>
        ) : null}
      </Card>

      {query.isError ? (
        <ErrorBanner
          message={
            query.error instanceof Error ? query.error.message : 'The statistics could not be loaded.'
          }
          onRetry={() => void query.refetch()}
        />
      ) : null}

      {preset === 'custom' && range === null ? (
        <EmptyState title="Pick a period" description="Choose a start and an end date." />
      ) : query.isLoading ? (
        <Skeleton className="h-48 w-full" />
      ) : data ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <Stat label="Jobs" value={data.totals.jobs} />
            <Stat label="Files" value={data.totals.files} />
            <Stat label="Observables" value={data.totals.observables} />
            <Stat label="Analyzer runs" value={data.totals.analyzer_runs} />
            <Stat
              label="Cache used"
              value={percent(data.totals.cache_ratio)}
              hint={`${data.totals.cache_hits} of ${data.totals.analyzer_runs} runs`}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Jobs over time" className="lg:col-span-2">
              <Timeline data={data} />
            </Card>
            <Card title="By verdict">
              <Bars
                rows={data.by_verdict
                  .filter((row) => row.count > 0)
                  .sort((a, b) => b.count - a.count)}
                empty="No job in this period."
                colorOf={(key) => VERDICT_BAR[key] ?? 'bg-verdict-unknown'}
              />
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="By type">
              <Bars rows={data.by_type} empty="No job in this period." />
            </Card>
            <Card title="By origin">
              <Bars rows={data.by_origin} empty="No job in this period." />
            </Card>
          </div>

          <Card title="Submissions per user">
            {data.by_user.length === 0 ? (
              <p className="text-sm text-muted">No job in this period.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="text-left text-xs text-muted">
                    <tr>
                      <th className="py-1.5 pr-4 font-medium">User</th>
                      <th className="py-1.5 pr-4 font-medium">Jobs</th>
                      <th className="py-1.5 pr-4 font-medium">Files</th>
                      <th className="py-1.5 font-medium">Share</th>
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

          <Card title="By analyzer">
            <SourcesBars rows={data.providers} />
          </Card>
        </>
      ) : null}
    </div>
  );
}
