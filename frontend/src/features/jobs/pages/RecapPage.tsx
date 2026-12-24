/**
 * Investigation info: everything the analysis established about one observable.
 *
 * Built by the server from the stored summaries, so opening it costs no quota.
 * The sections follow the questions an analyst asks in order: what is it, where
 * does it sit on the network, what certificates does it present, who registered
 * it, what did each source say, and how do the pieces connect.
 */

import { useQuery } from '@tanstack/react-query';
import {
  ArrowLeft,
  Camera,
  Globe,
  KeyRound,
  MapPin,
  Network,
  ScrollText,
  Server,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Card, EmptyState, ErrorBanner, Skeleton, Stat } from '@/components/ui';
import { JobStatusBadge, ReportStatusBadge, VerdictBadge } from '@/components/ui/verdict';
import { ScreenshotViewer } from '@/components/ui/ScreenshotViewer';
import { XenoScoreBadge } from '@/components/ui/XenoScoreBadge';
import { ApiError } from '@/lib/api-client';
import { formatDateTime } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import { jobsApi } from '../api';
import type { Recap, RecapScreenshot } from '../api';
import { RelationGraph } from '../components/RelationGraph';

function ValueList({
  values,
  empty = strings.recapPage.noneFound,
}: {
  values: string[];
  empty?: string;
}) {
  if (values.length === 0) {
    return <p className="text-sm text-muted">{empty}</p>;
  }
  return (
    <ul className="flex flex-wrap gap-1.5">
      {values.map((value) => (
        <li
          key={value}
          className="break-all rounded-md border border-border bg-surface-sunken px-2 py-0.5 font-mono text-xs"
        >
          {value}
        </li>
      ))}
    </ul>
  );
}

function Labelled({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="mb-1.5 text-xs font-medium text-faint">{label}</h3>
      {children}
    </div>
  );
}

function SubjectSection({ recap }: { recap: Recap }) {
  const { subject } = recap;
  return (
    <Card
      title={subject.observable_value}
      description={fill(strings.recapPage.observabletypeRequestedBy, {
        observabletype: subject.observable_type.toUpperCase(),
        requestedbyname: subject.requested_by_name,
        createdat: formatDateTime(subject.created_at),
      })}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <XenoScoreBadge score={recap.xeno_score} />
          <VerdictBadge verdict={subject.verdict} />
        </div>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat
          label={strings.recapPage.jobStatus}
          value={<JobStatusBadge status={subject.status} />}
        />
        <Stat
          label={strings.recapPage.pivotJobs}
          value={subject.jobs - 1}
          hint={strings.recapPage.derivedFromThisObservable}
        />
        <Stat
          label={strings.recapPage.reports}
          value={subject.reports}
          hint={strings.recapPage.acrossTheWholeTree}
        />
        <Stat label={strings.recapPage.tlp} value={subject.tlp.toUpperCase()} />
      </div>
      {subject.tags.length > 0 ? (
        <div className="mt-4 flex flex-wrap gap-1.5">
          {subject.tags.map((tag) => (
            <Badge key={tag}>{tag}</Badge>
          ))}
        </div>
      ) : null}
    </Card>
  );
}

function NetworkSection({ recap }: { recap: Recap }) {
  const { network } = recap;
  return (
    <Card title={strings.recapPage.network} icon={<Network className="h-4 w-4" aria-hidden />}>
      <div className="grid gap-5 md:grid-cols-2">
        <Labelled label={strings.recapPage.addresses}>
          <ValueList values={network.ips} />
        </Labelled>
        <Labelled label={strings.recapPage.domains}>
          <ValueList values={network.domains} />
        </Labelled>
        <Labelled label={strings.recapPage.autonomousSystems}>
          <ValueList values={network.asns} />
        </Labelled>
        <Labelled label={strings.recapPage.countries}>
          <ValueList values={network.countries} />
        </Labelled>
        <Labelled label={strings.recapPage.cities}>
          <ValueList values={network.cities} />
        </Labelled>
        <Labelled label={strings.recapPage.openPorts}>
          <ValueList values={network.ports} />
        </Labelled>
        <Labelled label={strings.recapPage.technologies}>
          <ValueList values={network.technologies} />
        </Labelled>
        <Labelled label={strings.recapPage.knownCves}>
          <ValueList values={network.cves} />
        </Labelled>
      </div>
    </Card>
  );
}

function CertificateSection({ recap }: { recap: Recap }) {
  const { certificates } = recap;
  return (
    <Card
      title={strings.recapPage.certificates}
      icon={<KeyRound className="h-4 w-4" aria-hidden />}
    >
      <div className="grid gap-5 md:grid-cols-2">
        <Labelled label={strings.recapPage.namesCertified}>
          <ValueList values={certificates.names} />
        </Labelled>
        <Labelled label={strings.recapPage.issuers}>
          <ValueList values={certificates.issuers} />
        </Labelled>
      </div>
      {certificates.certificates.length > 0 ? (
        <div className="mt-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-faint">
              <tr>
                <th className="py-1 pr-3 font-medium">{strings.recapPage.subject}</th>
                <th className="py-1 pr-3 font-medium">{strings.recapPage.issuer}</th>
                <th className="py-1 pr-3 font-medium">{strings.recapPage.validFrom}</th>
                <th className="py-1 font-medium">{strings.recapPage.validUntil}</th>
              </tr>
            </thead>
            <tbody>
              {certificates.certificates.map((cert, index) => (
                <tr
                  key={`${String(cert.label)}-${index}`}
                  className="border-t border-border-subtle"
                >
                  <td className="break-all py-1 pr-3 font-mono">{String(cert.label)}</td>
                  <td className="break-all py-1 pr-3">{String(cert.issuer ?? '—')}</td>
                  <td className="py-1 pr-3">{String(cert.not_before ?? cert.validity ?? '—')}</td>
                  <td className="py-1">{String(cert.not_after ?? '—')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </Card>
  );
}

/** The date, and how long ago it was: the number an analyst reads first on a domain. */
function RegistrationDate({ value }: { value: string }) {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return <span>{value}</span>;
  const days = Math.floor((Date.now() - parsed.getTime()) / 86_400_000);
  return (
    <span>
      {REGISTRATION_DATE.format(parsed)}
      <span className="ml-2 text-xs text-muted">
        {fill(days === 1 ? strings.recapPage.daysDayAgo : strings.recapPage.daysDaysAgo, { days })}
      </span>
    </span>
  );
}

const REGISTRATION_DATE = new Intl.DateTimeFormat('en-US', { dateStyle: 'medium' });

function RegistrationSection({ recap }: { recap: Recap }) {
  const { registration } = recap;
  return (
    <Card
      title={strings.recapPage.registration}
      icon={<ScrollText className="h-4 w-4" aria-hidden />}
    >
      <div className="grid gap-5 md:grid-cols-3">
        <Labelled label={strings.recapPage.registrar}>
          <ValueList values={registration.registrars} />
        </Labelled>
        <Labelled label={strings.recapPage.abuseContacts}>
          <ValueList values={registration.contacts} />
        </Labelled>
        <Labelled label={strings.recapPage.prefixes}>
          <ValueList values={registration.prefixes} />
        </Labelled>
        {registration.registered ? (
          <Labelled label={strings.recapPage.registered}>
            <RegistrationDate value={registration.registered} />
          </Labelled>
        ) : null}
      </div>
    </Card>
  );
}

function ScreenshotSection({ screenshots }: { screenshots: RecapScreenshot[] }) {
  return (
    <Card title={strings.recapPage.screenshots} icon={<Camera className="h-4 w-4" aria-hidden />}>
      {/* Served from this instance, like the job's own capture: a picture of a
          hostile page is never loaded from the page's host, and nothing in it is
          clickable. The page address is printed as text for the same reason. */}
      <ul className="grid gap-4 md:grid-cols-2">
        {screenshots.map((shot) => (
          <li
            key={shot.report_id}
            className="overflow-hidden rounded-lg border border-border bg-surface-sunken"
          >
            <ScreenshotViewer
              src={`/api/v1/jobs/${shot.job_id}/reports/${shot.report_id}/screenshot`}
              alt={fill(strings.recapPage.pageCaptureOfObservablevalueBy, {
                observablevalue: shot.observable_value,
                pluginname: shot.plugin_name,
              })}
              thumbClassName="max-h-72"
            />
            <div className="space-y-0.5 border-t border-border-subtle px-3 py-2 text-xs">
              <p className="font-medium">{shot.title ?? shot.observable_value}</p>
              {shot.final_url ? (
                <p className="break-all font-mono text-muted">{shot.final_url}</p>
              ) : null}
              <p className="text-faint">
                <Link to={`/jobs/${shot.job_id}`} className="text-primary hover:underline">
                  {shot.observable_value}
                </Link>{' '}
                · {shot.plugin_name}
              </p>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function VerdictsSection({ recap }: { recap: Recap }) {
  if (recap.verdicts.length === 0) {
    return (
      <EmptyState
        icon={<Server className="h-5 w-5" aria-hidden />}
        title={strings.recapPage.noSourceHasReported}
        description={strings.recapPage.nothingInThisInvestigationHas}
      />
    );
  }
  return (
    <Card
      title={strings.recapPage.perSourceVerdicts}
      icon={<Globe className="h-4 w-4" aria-hidden />}
    >
      <ul className="divide-y divide-border-subtle">
        {recap.verdicts.map((line) => (
          <li key={`${line.job_id}-${line.plugin_name}`} className="py-3 first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium">{line.plugin_name}</span>
              <Badge>{line.plugin_type}</Badge>
              <ReportStatusBadge status={line.status} />
              <Badge tone={line.verdict === 'malicious' ? 'danger' : 'neutral'}>
                {line.verdict}
              </Badge>
              {line.detection_ratio ? (
                <span className="font-mono text-xs text-muted">{line.detection_ratio}</span>
              ) : null}
            </div>
            {line.headline ? <p className="mt-1 text-sm text-muted">{line.headline}</p> : null}
            <div className="mt-1.5 flex flex-wrap gap-3 text-xs">
              <Link to={`/jobs/${line.job_id}`} className="text-primary hover:underline">
                {line.observable_value}
              </Link>
              {line.links.map((link) =>
                link.url ? (
                  <a
                    key={link.url}
                    href={link.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-primary hover:underline"
                  >
                    {link.label ?? link.url}
                  </a>
                ) : null,
              )}
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function RecapPage() {
  const { jobId = '' } = useParams();

  const query = useQuery({
    queryKey: ['job', jobId, 'recap'],
    queryFn: () => jobsApi.recap(jobId),
    enabled: jobId.length > 0,
  });

  if (query.isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-32" />
        <Skeleton className="h-96" />
      </div>
    );
  }

  if (query.error || !query.data) {
    return (
      <ErrorBanner
        message={
          query.error instanceof ApiError
            ? query.error.message
            : strings.recapPage.theInfoCouldNotBeLoaded
        }
        requestId={query.error instanceof ApiError ? query.error.requestId : undefined}
        onRetry={() => void query.refetch()}
      />
    );
  }

  const recap = query.data;
  return (
    <div>
      <PageHeader
        breadcrumb={[
          strings.common.home,
          strings.common.jobs,
          recap.subject.observable_value,
          strings.recapPage.info,
        ]}
        title={fill(strings.recapPage.infoOnObservablevalue, {
          observablevalue: recap.subject.observable_value,
        })}
        description={strings.recapPage.factsEstablishedByEveryFinished}
        actions={
          <Link
            to={`/jobs/${jobId}`}
            className="inline-flex items-center gap-1.5 text-sm text-primary hover:underline"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden />
            {strings.recapPage.backToTheJob}
          </Link>
        }
      />

      <div className="space-y-5">
        <SubjectSection recap={recap} />
        {recap.screenshots.length > 0 ? (
          <ScreenshotSection screenshots={recap.screenshots} />
        ) : null}
        <NetworkSection recap={recap} />
        <CertificateSection recap={recap} />
        <RegistrationSection recap={recap} />
        <VerdictsSection recap={recap} />
        <Card title={strings.common.relations} icon={<MapPin className="h-4 w-4" aria-hidden />}>
          <RelationGraph graph={recap.graph} />
        </Card>
      </div>
    </div>
  );
}
