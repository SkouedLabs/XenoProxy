/**
 * Job detail with live progress.
 *
 * While the job is running the page polls at a short interval; it stops as soon
 * as the job reaches a terminal status, so an idle tab costs nothing.
 *
 * The reports are grouped by lifecycle phase — analyzers, then connectors, then
 * pivots — because that is the order they ran in and the only order in which
 * the outcome reads correctly: a connector's "exported" line means nothing until
 * the verdict above it exists.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  CircleStop,
  Database,
  Download,
  ExternalLink,
  Fingerprint,
  FileText,
  Camera,
  GitBranch,
  Network,
  Paperclip,
  RefreshCw,
  RotateCcw,
  Send,
  Server,
  ServerCrash,
  ShieldAlert,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Skeleton } from '@/components/ui';
import { JsonViewer } from '@/components/ui/JsonViewer';
import { AiVerdictPanel } from '@/components/ui/AiVerdictPanel';
import {
  SandboxReportPanel,
  type SandboxNative,
} from '@/features/jobs/components/SandboxReportPanel';
import { ScreenshotViewer } from '@/components/ui/ScreenshotViewer';
import { useToast } from '@/components/ui/Toast';
import { XenoScoreBadge, XenoScoreExplanationPanel } from '@/components/ui/XenoScoreBadge';
import {
  JobStatusBadge,
  ObservableTypeBadge,
  ReportStatusBadge,
  VerdictBadge,
  VerdictBanner,
} from '@/components/ui/verdict';
import { ApiError } from '@/lib/api-client';
import { cn } from '@/lib/cn';
import { formatDuration, formatRelative } from '@/lib/format';
import { fill, rich, strings } from '@/lib/i18n';
import type { Detection, JobDetail, ObservableType, PluginReport, PluginType } from '@/lib/types';
import { jobsApi } from '../api';
import { Author } from '../components/Author';
import { DetectionGraph } from '../components/DetectionGraph';
import { SampleCard } from '../components/SampleCard';

const TERMINAL = new Set(['SUCCESS', 'PARTIAL_FAILURE', 'FAILED', 'KILLED']);

/** A report that has stopped without a result can be re-armed on its own. */
const RETRYABLE = new Set(['FAILED', 'KILLED', 'SKIPPED']);

const PHASES: { type: PluginType; title: string; description: string }[] = [
  {
    type: 'analyzer',
    title: strings.common.analyzers,
    description: strings.jobDetailPage.oneRowPerSourceWithItsIndividual,
  },
  {
    type: 'connector',
    title: strings.jobDetailPage.exports,
    description: strings.jobDetailPage.ranOnceTheVerdictWasAggregatedAnd,
  },
  {
    type: 'pivot',
    title: strings.common.pivots,
    description: strings.jobDetailPage.derivedTheObservablesWorthAnalysing,
  },
];

const PHASE_ICON: Record<PluginType, typeof Send> = {
  analyzer: Database,
  connector: Send,
  pivot: GitBranch,
};

type FactKey = 'ports' | 'cves' | 'countries' | 'networks' | 'organisations' | 'hostnames';

/**
 * Which facts mean something for which kind of observable. A file hash has no open
 * ports, no network and no geolocation, so those rows would only ever read "—";
 * what matters for it is how many engines flagged it, shown below as detection ratios.
 */
const FACTS_BY_TYPE: Record<ObservableType, FactKey[]> = {
  ip: ['ports', 'cves', 'countries', 'networks', 'organisations', 'hostnames'],
  domain: ['hostnames', 'networks', 'countries', 'organisations', 'ports', 'cves'],
  url: ['hostnames', 'networks', 'countries', 'organisations'],
  hash: [],
  file: [],
  phone: ['countries', 'organisations'],
  crypto: [],
  generic: [],
};

function SummaryFacts({ job }: { job: JobDetail }) {
  const summary = job.summary ?? {};
  const values: Record<FactKey, { label: string; value: string }> = {
    ports: { label: strings.jobDetailPage.openPorts, value: (summary.open_ports ?? []).join(', ') },
    cves: { label: strings.jobDetailPage.knownCves, value: (summary.cves ?? []).join(', ') },
    countries: {
      label: strings.jobDetailPage.geolocation,
      value: (summary.countries ?? []).join(', '),
    },
    networks: { label: strings.jobDetailPage.networks, value: (summary.asns ?? []).join(', ') },
    organisations: {
      label: strings.jobDetailPage.organisations,
      value: (summary.organisations ?? []).join(', '),
    },
    hostnames: {
      label: strings.jobDetailPage.hostnames,
      value: (summary.hostnames ?? []).slice(0, 8).join(', '),
    },
  };
  // A row with nothing to say is left out rather than shown as an empty dash.
  const facts = FACTS_BY_TYPE[job.observable_type]
    .map((key) => values[key])
    .filter((fact) => fact.value);
  const ratios = Object.entries(summary.detection_ratios ?? {});

  if (facts.length === 0 && ratios.length === 0) return null;

  return (
    <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {facts.map((fact) => (
        <div key={fact.label}>
          <dt className="text-xs font-medium text-faint">{fact.label}</dt>
          <dd className="mt-0.5 break-words font-mono text-xs">{fact.value}</dd>
        </div>
      ))}
      {ratios.length > 0 ? (
        <div>
          <dt className="text-xs font-medium text-faint">
            {strings.jobDetailPage.detectionRatios}
          </dt>
          <dd className="mt-0.5 font-mono text-xs">
            {ratios.map(([name, ratio]) => `${name}: ${ratio}`).join(', ')}
          </dd>
        </div>
      ) : null}
    </dl>
  );
}

/** Re-run one plugin of a job, leaving the other reports and their quota alone. */
function RetryReportButton({ jobId, report }: { jobId: string; report: PluginReport }) {
  const queryClient = useQueryClient();
  const toast = useToast();

  const mutation = useMutation({
    mutationFn: () => jobsApi.retryReport(jobId, report.id),
    onSuccess: () => {
      toast.success(
        fill(strings.jobDetailPage.pluginnameHasBeenQueuedAgain, {
          pluginname: report.plugin_name,
        }),
      );
      void queryClient.invalidateQueries({ queryKey: ['job', jobId] });
    },
    onError: (error) => {
      toast.error(
        strings.jobDetailPage.theRetryWasRefused,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  if (!RETRYABLE.has(report.status)) return null;

  return (
    <Button
      variant="ghost"
      loading={mutation.isPending}
      onClick={(event) => {
        event.stopPropagation();
        mutation.mutate();
      }}
      icon={<RotateCcw className="h-3.5 w-3.5" aria-hidden />}
      aria-label={fill(strings.jobDetailPage.retryPluginname, { pluginname: report.plugin_name })}
    >
      {strings.jobDetailPage.retry}
    </Button>
  );
}

/**
 * Which engines actually flagged the observable, for a source that runs many.
 *
 * "3/70" tells an analyst how loud the alarm is and nothing about whether to
 * believe it. Three agreeing vendors with the same family name is a finding;
 * three heuristic engines each calling it something different, on a file none
 * of the majors touched, is the background noise of a multi-engine service.
 * That judgement needs the names and what each one called it, which is what
 * this shows — and it shows them whatever the verdict, so a lone detection is
 * visible even when it was not loud enough to change the verdict.
 */
function EngineDetections({ detections }: { detections: Detection[] }) {
  if (detections.length === 0) {
    return null;
  }
  const malicious = detections.filter((entry) => entry.category === 'malicious').length;
  return (
    <section className="rounded-lg border border-border bg-surface-sunken p-3">
      <h4 className="mb-2 flex items-center gap-1.5 text-xs font-medium text-faint">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden />
        {fill(
          detections.length > 1
            ? strings.jobDetailPage.countEnginesFlaggedThisMalicious
            : strings.jobDetailPage.countEngineFlaggedThisMalicious,
          {
            count: detections.length,
            malicious:
              malicious > 0 ? fill(strings.jobDetailPage.maliciousAsMalicious, { malicious }) : '',
          },
        )}
      </h4>
      <ul className="flex flex-wrap gap-1.5">
        {detections.map((entry) => (
          <li
            key={`${entry.engine}-${entry.result ?? ''}`}
            className={cn(
              'flex items-baseline gap-1.5 rounded-md border px-2 py-1 text-[11px]',
              entry.category === 'malicious'
                ? 'border-danger-border bg-danger-soft'
                : 'border-warning-border bg-warning-soft',
            )}
          >
            <span className="font-medium">{entry.engine}</span>
            {entry.result ? <span className="font-mono text-muted">{entry.result}</span> : null}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** What a pivot derived, and the jobs it created. */
function PivotOutcome({ report }: { report: PluginReport }) {
  const derived = report.derived_observables ?? [];
  const spawned = report.spawned_job_ids ?? [];

  if (derived.length === 0) {
    return (
      <p className="text-sm text-muted">
        {report.summary_data?.headline ?? strings.jobDetailPage.thisPivotFoundNothingToFollow}
      </p>
    );
  }

  return (
    <div className="space-y-3">
      <p className="text-sm">{report.summary_data?.headline}</p>
      <ul className="space-y-1">
        {derived.map((entry, index) => (
          <li key={entry.value} className="flex flex-wrap items-center gap-2 text-sm">
            <code className="rounded-md border border-border bg-surface-sunken px-2 py-0.5 font-mono text-xs">
              {entry.value}
            </code>
            {entry.reason ? <span className="text-xs text-muted">{entry.reason}</span> : null}
            {spawned[index] ? (
              <Link
                to={`/jobs/${spawned[index]}`}
                className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
              >
                {strings.jobDetailPage.openTheChildJob}
                <ExternalLink className="h-3 w-3" aria-hidden />
              </Link>
            ) : (
              <Badge tone="neutral">{strings.jobDetailPage.noJobCreated}</Badge>
            )}
          </li>
        ))}
      </ul>
      {spawned.length === 0 ? (
        <p className="text-xs text-muted">
          {strings.jobDetailPage.noChildJobWasCreatedPivotingMayBe}
        </p>
      ) : null}
    </div>
  );
}

interface ReferentialHit {
  id: string;
  name: string;
  category?: string | null;
  key?: string | null;
  total: number;
  total_capped?: boolean;
  columns: string[];
  rows: (string | number | boolean | null)[][];
  url?: string | null;
}

/**
 * What the team's own referentials hold about the observable.
 *
 * Internal context reads differently from threat intelligence: it says who owns
 * the asset or whether it was seen before, not whether it is hostile. One card
 * per referential, with the matching rows and a link to open it in RefExposer.
 */
function ReferentialHits({ hits }: { hits: ReferentialHit[] }) {
  return (
    <div className="space-y-3">
      {hits.map((hit) => (
        <section
          key={hit.id}
          className="overflow-hidden rounded-lg border border-border bg-surface-sunken"
        >
          <header className="flex flex-wrap items-center gap-2 border-b border-border-subtle px-3 py-2">
            <Database className="h-3.5 w-3.5 text-muted" aria-hidden />
            <h4 className="text-sm font-medium">{hit.name}</h4>
            {hit.category ? <Badge>{hit.category}</Badge> : null}
            <span className="text-xs text-muted">
              {fill(
                hit.total_capped
                  ? hit.total === 1 && !hit.total_capped
                    ? strings.jobDetailPage.totalMatchKey
                    : strings.jobDetailPage.totalMatchesKey
                  : hit.total === 1 && !hit.total_capped
                    ? strings.jobDetailPage.totalMatchKey2
                    : strings.jobDetailPage.totalMatchesKey2,
                {
                  total: hit.total,
                  key: hit.key ? fill(strings.jobDetailPage.onKey, { key: hit.key }) : '',
                },
              )}
            </span>
            {hit.url ? (
              <a
                href={hit.url}
                target="_blank"
                rel="noreferrer noopener"
                className="ml-auto inline-flex items-center gap-1 text-xs text-primary hover:underline"
              >
                {strings.jobDetailPage.open}
                <ExternalLink className="h-3 w-3" aria-hidden />
              </a>
            ) : null}
          </header>
          {hit.rows.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-faint">
                    {hit.columns.map((column) => (
                      <th key={column} scope="col" className="px-3 py-1.5 font-medium">
                        {column}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {hit.rows.map((row, index) => (
                    <tr key={index} className="border-t border-border-subtle">
                      {row.map((value, cell) => (
                        <td key={cell} className="max-w-xs break-words px-3 py-1.5 font-mono">
                          {value === null || value === undefined ? '' : String(value)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ))}
    </div>
  );
}

function ReportPanel({ jobId, report }: { jobId: string; report: PluginReport }) {
  const summary = report.summary_data ?? {};
  const detailQuery = useQuery({
    queryKey: ['job', jobId, 'report', report.plugin_name],
    queryFn: () => jobsApi.report(jobId, report.plugin_name),
    enabled: report.status === 'SUCCESS' || report.status === 'FAILED',
  });

  if (report.status === 'PENDING' || report.status === 'RUNNING') {
    return (
      <div className="space-y-2 p-4">
        <Skeleton className="h-4 w-1/3" />
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
      </div>
    );
  }

  if (report.status === 'FAILED') {
    return (
      <div className="p-4">
        <div className="flex items-start gap-2.5 rounded-lg border border-danger-border bg-danger-soft p-3.5">
          <ServerCrash className="mt-0.5 h-4 w-4 shrink-0 text-danger" aria-hidden />
          <div>
            <p className="text-sm font-medium text-danger">
              {fill(strings.jobDetailPage.thisPlugintypeFailed, { plugintype: report.plugin_type })}
            </p>
            <p className="mt-1 text-xs text-muted">
              {report.errors ?? strings.jobDetailPage.noReasonReported}
            </p>
            <p className="mt-2 text-xs text-muted">
              {strings.jobDetailPage.theOtherPluginsOfThisJobWere}
            </p>
            <div className="mt-2">
              <RetryReportButton jobId={jobId} report={report} />
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (report.status === 'KILLED') {
    return (
      <div className="p-4">
        <p className="text-sm text-muted">
          {report.errors ?? strings.jobDetailPage.thisPluginWasStoppedBeforeItProduced}
        </p>
        <div className="mt-2">
          <RetryReportButton jobId={jobId} report={report} />
        </div>
      </div>
    );
  }

  if (report.status === 'SKIPPED') {
    return (
      <div className="p-4">
        <p className="text-sm text-muted">
          {report.errors ??
            fill(strings.jobDetailPage.thisPlugintypeWasSkipped, {
              plugintype: report.plugin_type,
            })}
        </p>
        <div className="mt-2">
          <RetryReportButton jobId={jobId} report={report} />
        </div>
      </div>
    );
  }

  if (report.plugin_type === 'pivot') {
    return (
      <div className="space-y-4 p-4">
        <PivotOutcome report={report} />
        <JsonViewer data={detailQuery.data?.raw_output ?? null} />
      </div>
    );
  }

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center gap-2">
        {summary.verdict ? <VerdictBadge verdict={summary.verdict} /> : null}
        {report.from_cache ? (
          <Badge tone="info" title={strings.jobDetailPage.servedFromAPreviousIdenticalLookup}>
            <Database className="h-3 w-3" aria-hidden />
            {strings.jobDetailPage.fromCache}
          </Badge>
        ) : null}
        {summary.score !== null && summary.score !== undefined ? (
          <Badge>{fill(strings.jobDetailPage.scoreScore, { score: summary.score })}</Badge>
        ) : null}
        {summary.detection_ratio ? (
          <Badge>
            {fill(strings.jobDetailPage.detectionsDetectionratio, {
              detectionratio: summary.detection_ratio,
            })}
          </Badge>
        ) : null}
        <span className="text-xs text-muted">{formatDuration(report.execution_time_ms)}</span>
      </div>

      {summary.headline ? <p className="text-sm">{summary.headline}</p> : null}

      <EngineDetections detections={summary.detections ?? []} />

      {report.plugin_name === 'refexposer' &&
      Array.isArray(summary.extra?.referentials) &&
      (summary.extra.referentials as ReferentialHit[]).length > 0 ? (
        <ReferentialHits hits={summary.extra.referentials as ReferentialHit[]} />
      ) : null}

      {report.plugin_name.startsWith('joesandbox') && summary.extra?.sandbox ? (
        <SandboxReportPanel jobId={jobId} native={summary.extra.sandbox as SandboxNative} />
      ) : null}

      {/* The capture comes back through the API, never from the provider: the
          analyst's address stays private and the content policy stays closed
          to remote images. It is a picture of a hostile page, so it is not
          enlarged on hover and nothing in it is clickable. */}
      {summary.screenshot_url ? (
        <figure className="overflow-hidden rounded-lg border border-border bg-surface-sunken">
          <ScreenshotViewer
            src={`/api/v1/jobs/${jobId}/reports/${report.id}/screenshot`}
            alt={fill(strings.jobDetailPage.pageCaptureTakenByPluginname, {
              pluginname: report.plugin_name,
            })}
          />
          <figcaption className="flex items-center gap-1.5 border-t border-border-subtle px-3 py-1.5 text-[11px] text-faint">
            <Camera className="h-3 w-3" aria-hidden />
            {fill(strings.jobDetailPage.capturedByPluginnameServedFromThis, {
              pluginname: report.plugin_name,
            })}
          </figcaption>
        </figure>
      ) : null}

      {(summary.tags ?? []).length > 0 ? (
        <div className="flex flex-wrap gap-1">
          {(summary.tags ?? []).map((tag) => (
            <Badge key={tag}>{tag}</Badge>
          ))}
        </div>
      ) : null}

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: strings.jobDetailPage.openPorts, value: (summary.open_ports ?? []).join(', ') },
          { label: strings.jobDetailPage.country, value: summary.country ?? '' },
          { label: strings.jobDetailPage.network, value: summary.asn ?? '' },
          { label: strings.jobDetailPage.organisation, value: summary.organisation ?? '' },
          {
            label: strings.jobDetailPage.hostnames,
            value: (summary.hostnames ?? []).slice(0, 6).join(', '),
          },
          { label: strings.common.running, value: (summary.technologies ?? []).join(', ') },
          { label: strings.jobDetailPage.cves, value: (summary.cves ?? []).join(', ') },
        ]
          .filter((entry) => entry.value)
          .map((entry) => (
            <div key={entry.label}>
              <dt className="text-xs font-medium text-faint">{entry.label}</dt>
              <dd className="mt-0.5 break-words font-mono text-xs">{entry.value}</dd>
            </div>
          ))}
      </dl>

      {report.plugin_name !== 'refexposer' &&
      (summary.links ?? []).filter((link) => link.url).length > 0 ? (
        <div className="flex flex-wrap gap-3">
          {(summary.links ?? [])
            .filter((link) => link.url)
            .map((link) => (
              <a
                key={link.url}
                href={link.url}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
              >
                {link.label}
                <ExternalLink className="h-3 w-3" aria-hidden />
              </a>
            ))}
        </div>
      ) : null}

      <JsonViewer data={detailQuery.data?.raw_output ?? null} />
    </div>
  );
}

/** What one plugin reported, as a card: the outcome at a glance, the detail one click away. */
function ReportCard({
  jobId,
  report,
  onSelect,
}: {
  jobId: string;
  report: PluginReport;
  onSelect: (pluginName: string) => void;
}) {
  const failed = report.status === 'FAILED' || report.status === 'SKIPPED';
  const line = failed ? report.errors : (report.summary_data?.headline ?? null);

  return (
    <article className="flex flex-col rounded-lg border border-border bg-surface transition-colors duration-fast ease-out hover:border-border-strong hover:bg-surface-hover">
      <button
        type="button"
        onClick={() => onSelect(report.plugin_name)}
        className="flex flex-1 flex-col gap-2 rounded-lg p-3 text-left focus-visible:shadow-focus focus-visible:outline-none"
      >
        <span className="flex items-start justify-between gap-2">
          <span className="min-w-0 break-words text-sm font-medium">{report.plugin_name}</span>
          <ReportStatusBadge status={report.status} />
        </span>
        <span className="flex flex-wrap items-center gap-1.5">
          {report.plugin_type === 'analyzer' && report.summary_data?.verdict ? (
            <VerdictBadge verdict={report.summary_data.verdict} />
          ) : null}
          {report.from_cache ? <Badge tone="info">{strings.jobDetailPage.cache}</Badge> : null}
          {routeLabel(report.route) ? (
            <Badge
              tone={report.route === 'direct' || report.route === 'mixed' ? 'warning' : 'info'}
              title={strings.jobDetailPage.howThisPluginsRequestsLeftXenoproxy}
            >
              {routeLabel(report.route)}
            </Badge>
          ) : null}
        </span>
        <span className="line-clamp-3 text-xs text-muted">
          {line ?? strings.jobDetailPage.noSummary}
        </span>
      </button>
      <div className="flex items-center justify-between gap-2 border-t border-border-subtle px-3 py-1.5">
        <span className="text-xs text-faint">{formatDuration(report.execution_time_ms)}</span>
        <RetryReportButton jobId={jobId} report={report} />
      </div>
    </article>
  );
}

/** The reports of one lifecycle phase, as a grid that wraps instead of scrolling sideways. */
function PhaseGrid({
  job,
  phase,
  onSelect,
}: {
  job: JobDetail;
  phase: (typeof PHASES)[number];
  onSelect: (pluginName: string) => void;
}) {
  const reports = job.reports.filter((report) => report.plugin_type === phase.type);
  if (reports.length === 0) return null;
  const Icon = PHASE_ICON[phase.type];

  return (
    <Card
      title={
        <span className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-muted" aria-hidden />
          {phase.title}
          <span className="text-xs font-normal text-faint">{reports.length}</span>
        </span>
      }
      description={phase.description}
      className="mb-4"
    >
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {reports.map((report) => (
          <ReportCard key={report.id} jobId={job.id} report={report} onSelect={onSelect} />
        ))}
      </div>
    </Card>
  );
}

const REGISTRATION_DATE = new Intl.DateTimeFormat('en-US', { dateStyle: 'medium' });

/**
 * The registration date an RDAP or WHOIS analyzer read, for a domain job.
 *
 * Only analyzers that report a registration event count, and only for a domain:
 * an IP's "registration" is its allocation, which would read as a date for the wrong thing.
 */
/** One report's route as a short label, or null when nothing went out (local plugin, old report). */
function routeLabel(route: string | null | undefined): string | null {
  if (!route || route === 'cache') return null;
  if (route === 'direct') return 'direct';
  if (route === 'mixed') return strings.jobDetailPage.mixedRoutes;
  return fill(strings.jobDetailPage.viaRoute, { route });
}

/** How many reports left through each route, so an analyst sees at a glance whether a
 * search was anonymised. Reports that made no request are not counted. */
function RouteSummary({ reports }: { reports: PluginReport[] }) {
  const counts = new Map<string, number>();
  for (const report of reports) {
    if (!report.route) continue;
    const key = report.route === 'cache' ? 'cache' : (routeLabel(report.route) ?? report.route);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  if (counts.size === 0) return null;
  const parts = [...counts.entries()].map(([label, n]) =>
    label === 'cache' ? fill(strings.jobDetailPage.nFromCache, { n }) : `${n} ${label}`,
  );
  const exposed = [...counts.keys()].some(
    (label) => label === 'direct' || label === strings.jobDetailPage.mixedRoutes,
  );
  return (
    <Badge
      tone={exposed ? 'warning' : 'info'}
      title={strings.jobDetailPage.howEachPluginsRequestsLeftXenoproxy}
    >
      {parts.join(' · ')}
    </Badge>
  );
}

function registrationOf(
  reports: PluginReport[],
): { date: string; days: number; source: string } | null {
  for (const report of reports) {
    if (report.plugin_type !== 'analyzer' || report.status !== 'SUCCESS') continue;
    const extra = (report.summary_data?.extra ?? {}) as Record<string, unknown>;
    const events = (extra.events ?? {}) as Record<string, unknown>;
    const raw = extra.registered ?? events.registration;
    if (typeof raw !== 'string' || Number.isNaN(new Date(raw).getTime())) continue;
    // Counted now, not at scan time: an old job should not show a stale age.
    const days = Math.floor((Date.now() - new Date(raw).getTime()) / 86_400_000);
    return { date: raw, days, source: report.plugin_name };
  }
  return null;
}

function RegistrationBadge({
  observableType,
  reports,
}: {
  observableType: ObservableType;
  reports: PluginReport[];
}) {
  if (observableType !== 'domain') return null;
  const found = registrationOf(reports);
  if (!found) return null;
  const when = REGISTRATION_DATE.format(new Date(found.date));
  const age = ` · ${found.days} day${found.days === 1 ? '' : 's'} ago`;
  return (
    <Badge
      tone="info"
      title={fill(strings.jobDetailPage.registrationDateReadBySource, { source: found.source })}
    >
      {fill(strings.jobDetailPage.registeredWhenAge, { when, age })}
    </Badge>
  );
}

export function JobDetailPage() {
  const { jobId = '' } = useParams();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const toast = useToast();
  const [exporting, setExporting] = useState<'json' | 'markdown' | 'html' | null>(null);

  const query = useQuery({
    queryKey: ['job', jobId],
    queryFn: () => jobsApi.get(jobId),
    refetchInterval: (currentQuery) => {
      const data = currentQuery.state.data;
      return data && TERMINAL.has(data.status) ? false : 2000;
    },
  });

  const job = query.data;

  const childrenQuery = useQuery({
    queryKey: ['job', jobId, 'children'],
    queryFn: () => jobsApi.children(jobId),
    // Only worth asking once the job ran a pivot.
    enabled: Boolean(job && (job.requested_pivots ?? []).length > 0),
  });

  // Rebuilt from the stored reports on every call, so it follows the job while it runs
  // and is fetched again when the status changes.
  const detectionQuery = useQuery({
    queryKey: ['job', jobId, 'detection-graph', job?.status],
    queryFn: () => jobsApi.detectionGraph(jobId),
    enabled: Boolean(job),
    refetchInterval: job && TERMINAL.has(job.status) ? false : 4000,
  });

  const iocQuery = useQuery({
    queryKey: ['job', jobId, 'iocs', job?.status],
    queryFn: () => jobsApi.iocs(jobId),
    enabled: Boolean(job),
    retry: false,
  });

  const rerunMutation = useMutation({
    mutationFn: () => jobsApi.rerun(jobId),
    onSuccess: (newJob) => {
      toast.success(strings.jobDetailPage.aFreshRunHasBeenQueued);
      void queryClient.invalidateQueries({ queryKey: ['jobs'] });
      window.location.assign(`/jobs/${newJob.id}`);
    },
    onError: (error) => {
      toast.error(
        strings.jobDetailPage.theReRunWasRefused,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const killMutation = useMutation({
    mutationFn: () => jobsApi.kill(jobId),
    onSuccess: (response) => {
      toast.success(strings.jobDetailPage.stopRequested, response.message);
      void queryClient.invalidateQueries({ queryKey: ['job', jobId] });
    },
    onError: (error) => {
      toast.error(
        strings.jobDetailPage.theJobCouldNotBeStopped,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const activeTab = params.get('tab') ?? 'overview';

  const progress = useMemo(() => {
    if (!job) return { done: 0, total: 0 };
    const done = job.reports.filter(
      (report) => !['PENDING', 'RUNNING'].includes(report.status),
    ).length;
    return { done, total: job.reports.length };
  }, [job]);

  async function download(format: 'json' | 'markdown' | 'html') {
    setExporting(format);
    try {
      await jobsApi.download(jobId, format);
    } catch (error) {
      toast.error(
        strings.jobDetailPage.theExportFailed,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    } finally {
      setExporting(null);
    }
  }

  function setTab(tab: string) {
    const next = new URLSearchParams(params);
    next.set('tab', tab);
    setParams(next, { replace: true });
  }

  if (query.isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-24" />
        <Skeleton className="h-48" />
      </div>
    );
  }

  if (query.error || !job) {
    return (
      <ErrorBanner
        message={
          query.error instanceof ApiError
            ? query.error.message
            : strings.jobDetailPage.theJobCouldNotBeLoaded
        }
        requestId={query.error instanceof ApiError ? query.error.requestId : undefined}
        onRetry={() => void query.refetch()}
      />
    );
  }

  const running = !TERMINAL.has(job.status);
  const children = childrenQuery.data ?? [];

  return (
    <div>
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.jobs, job.observable_value]}
        title={job.observable_value}
        description={fill(strings.jobDetailPage.submittedCreatedat, {
          createdat: formatRelative(job.created_at),
        })}
        actions={
          <>
            {running ? (
              <Button
                variant="danger"
                onClick={() => killMutation.mutate()}
                loading={killMutation.isPending}
                icon={<CircleStop className="h-4 w-4" aria-hidden />}
              >
                {strings.jobDetailPage.stop}
              </Button>
            ) : null}
            <Button
              onClick={() => navigate(`/jobs/${job.id}/info`)}
              icon={<Network className="h-4 w-4" aria-hidden />}
            >
              {strings.jobDetailPage.info}
            </Button>
            <Button
              onClick={() => void download('markdown')}
              loading={exporting === 'markdown'}
              icon={<FileText className="h-4 w-4" aria-hidden />}
            >
              {strings.jobDetailPage.markdown}
            </Button>
            <Button
              onClick={() => void download('html')}
              loading={exporting === 'html'}
              icon={<FileText className="h-4 w-4" aria-hidden />}
            >
              {strings.jobDetailPage.htmlReport}
            </Button>
            <Button
              onClick={() => void download('json')}
              loading={exporting === 'json'}
              icon={<Download className="h-4 w-4" aria-hidden />}
            >
              {strings.common.json}
            </Button>
            <Button
              variant="primary"
              onClick={() => rerunMutation.mutate()}
              loading={rerunMutation.isPending}
              icon={<RefreshCw className="h-4 w-4" aria-hidden />}
            >
              {strings.jobDetailPage.reRun}
            </Button>
          </>
        }
      />

      {job.parent_job_id ? (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-border bg-surface-sunken p-3.5 text-sm">
          <GitBranch className="h-4 w-4 text-muted" aria-hidden />
          <span>
            {rich(strings.jobDetailPage.thisJobWasDerivedByThePivotnamePivot, {
              pivotname: <strong>{job.pivot_name}</strong>,
              depth: job.depth,
            })}
          </span>
          <Link to={`/jobs/${job.parent_job_id}`} className="text-primary hover:underline">
            {strings.jobDetailPage.openTheParentJob}
          </Link>
        </div>
      ) : null}

      <VerdictBanner verdict={job.verdict}>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Author
            name={job.requested_by_name}
            origin={job.origin}
            address={job.submitter_ip}
            userAgent={job.submitter_user_agent}
          />
          {job.file_name ? (
            <Badge tone="primary" title={strings.jobDetailPage.submittedAsAFileTheObservableIsIts}>
              <Paperclip className="h-3 w-3" aria-hidden />
              {job.file_name}
              {job.file_size
                ? fill(strings.jobDetailPage.valueKib, {
                    value: Math.max(1, Math.round(job.file_size / 1024)),
                  })
                : ''}
            </Badge>
          ) : null}
          <span className="h-4 w-px bg-border" aria-hidden />
          <ObservableTypeBadge type={job.observable_type} />
          <JobStatusBadge status={job.status} />
          <XenoScoreBadge score={job.xeno_score} />
          <RegistrationBadge observableType={job.observable_type} reports={job.reports} />
          <Badge tone="neutral">
            {fill(strings.jobDetailPage.tlpTlp, { tlp: job.tlp.toUpperCase() })}
          </Badge>
          {job.playbook_name ? <Badge tone="primary">{job.playbook_name}</Badge> : null}
          {job.force_rescan ? (
            <Badge tone="warning">{strings.jobDetailPage.cacheBypassed}</Badge>
          ) : null}
          {job.proxy_profiles?.length ? (
            <Badge tone="info">
              {fill(strings.jobDetailPage.viaProxyProxyprofiles, {
                proxyprofiles: job.proxy_profiles.join(', '),
              })}
            </Badge>
          ) : null}
          {job.reports.some((report) => report.route) ? (
            <RouteSummary reports={job.reports} />
          ) : (job.summary?.analyzers_from_cache ?? 0) > 0 ? (
            <Badge tone="info">
              <Database className="h-3 w-3" aria-hidden />
              {job.summary.analyzers_from_cache} {strings.jobDetailPage.fromCache2}
            </Badge>
          ) : null}
          {job.tags.map((tag) => (
            <Badge key={tag}>{tag}</Badge>
          ))}
        </div>
        <XenoScoreExplanationPanel score={job.xeno_score} />
        <AiVerdictPanel
          report={job.reports.find((report) => report.plugin_name === 'ai_assessment')}
          aggregated={job.verdict}
        />

        {/* What is running there, next to the verdict rather than four
            screens down in a raw payload. An analyst reading "malicious" on an
            address asks what it is serving immediately afterwards, and a
            version next to a CVE list is most of the triage. */}
        {(job.summary?.technologies ?? []).length > 0 ? (
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            <span className="flex items-center gap-1 text-xs text-faint">
              <Server className="h-3.5 w-3.5" aria-hidden />
              {strings.common.running}
            </span>
            {(job.summary.technologies ?? []).map((entry) => (
              <span
                key={entry}
                className="rounded-md border border-border bg-surface-sunken px-2 py-0.5 font-mono text-[11px]"
              >
                {entry}
              </span>
            ))}
          </div>
        ) : null}

        {running ? (
          <div className="mt-4">
            <div className="mb-1 flex justify-between text-xs text-muted">
              <span>
                {fill(strings.jobDetailPage.doneOfTotalPluginSFinished, {
                  done: progress.done,
                  total: progress.total,
                })}
              </span>
              <span>{strings.jobDetailPage.updatingLive}</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-pill bg-surface-sunken">
              <div
                className="h-full rounded-pill bg-gradient-to-r from-accent-from to-accent-to transition-[width] duration-slow ease-out"
                style={{
                  width: `${progress.total ? (progress.done / progress.total) * 100 : 0}%`,
                }}
              />
            </div>
          </div>
        ) : null}

        <SummaryFacts job={job} />
      </VerdictBanner>

      <div className="mt-4">
        {activeTab === 'overview' ? (
          <>
            {job.sample ? <SampleCard sample={job.sample} /> : null}

            <Card
              title={
                <span className="flex items-center gap-2">
                  <Network className="h-4 w-4 text-muted" aria-hidden />
                  {strings.jobDetailPage.detectionGraph}
                  <Badge tone="warning">{strings.jobDetailPage.alpha}</Badge>
                </span>
              }
              description={strings.jobDetailPage.whatEachSourceFoundAndTheChainOf}
              className="mb-4"
            >
              {detectionQuery.data && detectionQuery.data.nodes.length > 1 ? (
                <DetectionGraph key={job.id} graph={detectionQuery.data} />
              ) : detectionQuery.isLoading ? (
                <Skeleton className="h-40" />
              ) : detectionQuery.error ? (
                <p className="text-sm text-muted">
                  {strings.jobDetailPage.theGraphCouldNotBeBuilt}
                </p>
              ) : (
                <p className="text-sm text-muted">{strings.jobDetailPage.nothingHasBeenFoundYet}</p>
              )}
            </Card>

            {iocQuery.data && !iocQuery.data.withheld && iocQuery.data.items.length > 0 ? (
              <Card
                title={
                  <span className="flex items-center gap-2">
                    <Fingerprint className="h-4 w-4 text-muted" aria-hidden />
                    {strings.jobDetailPage.indicatorsOfCompromise}
                    <Badge tone="warning">{strings.jobDetailPage.alpha}</Badge>
                  </span>
                }
                description={strings.jobDetailPage.whatThisAnalysisYieldsToBlockHuntOr}
                className="mb-4 min-w-0"
              >
                <ul className="divide-y divide-border-subtle">
                  {iocQuery.data.items.map((item) => (
                    <li
                      key={`${item.type}:${item.value}`}
                      className="flex flex-wrap items-center justify-between gap-2 py-2"
                    >
                      <div className="min-w-0">
                        <p className="[overflow-wrap:anywhere] font-mono text-xs">{item.value}</p>
                        <p className="mt-0.5 text-xs text-faint">
                          {item.type} · {item.origin}
                          {item.sources.length > 0 ? ` · ${item.sources.join(', ')}` : ''}
                        </p>
                      </div>
                      <VerdictBadge verdict={item.verdict} />
                    </li>
                  ))}
                </ul>
              </Card>
            ) : null}

            {PHASES.map((phase) => (
              <PhaseGrid key={phase.type} job={job} phase={phase} onSelect={setTab} />
            ))}

            {children.length > 0 ? (
              <Card
                title={
                  <span className="flex items-center gap-2">
                    <GitBranch className="h-4 w-4 text-muted" aria-hidden />
                    {strings.jobDetailPage.childJobs}
                  </span>
                }
                description={strings.jobDetailPage.jobsAPivotCreatedFromThisOne}
              >
                <ul className="space-y-2">
                  {children.map((child) => (
                    <li key={child.id} className="flex flex-wrap items-center gap-2 text-sm">
                      <Link
                        to={`/jobs/${child.id}`}
                        className="font-mono text-xs text-primary hover:underline"
                      >
                        {child.observable_value}
                      </Link>
                      <ObservableTypeBadge type={child.observable_type} />
                      <JobStatusBadge status={child.status} />
                      <VerdictBadge verdict={child.verdict} />
                      {child.pivot_name ? (
                        <span className="text-xs text-muted">
                          {fill(strings.jobDetailPage.viaPivotname, {
                            pivotname: child.pivot_name,
                          })}
                        </span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </Card>
            ) : null}

            {(job.summary?.skipped_plugins ?? []).length > 0 ? (
              <details className="mt-4">
                <summary className="cursor-pointer text-xs text-muted">
                  {job.summary.skipped_plugins?.length}{' '}
                  {strings.jobDetailPage.pluginSWereAskedForButCouldNotRun}
                </summary>
                <ul className="mt-2 space-y-1">
                  {(job.summary.skipped_plugins ?? []).map((entry) => (
                    <li key={`${entry.type}-${entry.name}`} className="text-xs text-muted">
                      <span className="font-medium text-content">{entry.name}</span>
                      {` (${entry.type}) — ${entry.reason}`}
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </>
        ) : (
          (() => {
            const report = job.reports.find((entry) => entry.plugin_name === activeTab);
            const back = (
              <Button
                variant="ghost"
                onClick={() => setTab('overview')}
                icon={<ArrowLeft className="h-4 w-4" aria-hidden />}
                className="mb-3"
              >
                {strings.jobDetailPage.backToTheOverview}
              </Button>
            );
            if (!report) {
              return (
                <>
                  {back}
                  <Card>{strings.jobDetailPage.noSuchPluginInThisJob}</Card>
                </>
              );
            }
            return (
              <>
                {back}
                <Card
                  title={
                    <span className="flex items-center gap-2">
                      {report.plugin_name}
                      <Badge tone={report.plugin_type === 'analyzer' ? 'neutral' : 'info'}>
                        {report.plugin_type}
                      </Badge>
                    </span>
                  }
                >
                  <ReportPanel jobId={job.id} report={report} />
                </Card>
              </>
            );
          })()
        )}
      </div>
    </div>
  );
}
