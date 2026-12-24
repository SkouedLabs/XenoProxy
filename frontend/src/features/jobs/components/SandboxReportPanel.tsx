/** Native view of a Joe Sandbox analysis kept locally.
 *
 * Everything shown here comes from XenoProxy's own storage: the original HTML
 * report is only offered as a download, never rendered, because it is a page
 * produced by a sandbox that ran hostile code.
 */

import { useQuery } from '@tanstack/react-query';
import { Download } from 'lucide-react';
import { useState } from 'react';

import { Badge, Button } from '@/components/ui';
import { apiDownload } from '@/lib/api-client';
import { jobsApi } from '@/features/jobs/api';
import { fill, strings } from '@/lib/i18n';

interface Signature {
  name?: string;
  description?: string;
  severity?: string | number | null;
}

export interface SandboxNative {
  score?: number | null;
  confidence?: number | null;
  max_score?: number | null;
  max_confidence?: number | null;
  system?: string;
  product?: string;
  started?: string;
  signatures?: Signature[];
  ips?: string[];
  domains?: string[];
  urls?: string[];
  hashes?: string[];
  screenshot_count?: number;
  iocs?: { ips?: string[]; domains?: string[]; urls?: string[]; hashes?: string[] };
  unavailable?: Record<string, string> | string[];
  artifacts?: string[];
}

const KIND_LABEL: Record<string, string> = {
  html_report: strings.sandboxReportPanel.htmlReport,
  json_report: strings.sandboxReportPanel.jsonReport,
  ioc_list: strings.sandboxReportPanel.iocList,
  screenshots: strings.sandboxReportPanel.screenshots,
};

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function ValueList({ title, values }: { title: string; values: string[] | undefined }) {
  const [open, setOpen] = useState(false);
  if (!values || values.length === 0) return null;
  const shown = open ? values : values.slice(0, 8);
  return (
    <div className="space-y-1">
      <p className="text-xs font-medium uppercase tracking-wide text-muted">
        {title} ({values.length})
      </p>
      <ul className="space-y-0.5 font-mono text-xs break-all">
        {shown.map((value) => (
          <li key={value}>{value}</li>
        ))}
      </ul>
      {values.length > 8 ? (
        <button
          type="button"
          className="text-xs text-accent hover:underline"
          onClick={() => setOpen((v) => !v)}
        >
          {open
            ? strings.sandboxReportPanel.showLess
            : fill(strings.sandboxReportPanel.showAllCount, { count: values.length })}
        </button>
      ) : null}
    </div>
  );
}

export function SandboxReportPanel({ jobId, native }: { jobId: string; native: SandboxNative }) {
  const artifacts = useQuery({
    queryKey: ['job', jobId, 'artifacts'],
    queryFn: () => jobsApi.artifacts(jobId),
  });
  const files = artifacts.data ?? [];
  const signatures = native.signatures ?? [];
  const unavailable = Array.isArray(native.unavailable)
    ? native.unavailable.map((kind) => [kind, ''] as const)
    : Object.entries(native.unavailable ?? {});

  return (
    <div className="space-y-3 rounded-lg border border-border bg-surface-sunken p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold">{strings.sandboxReportPanel.joeSandbox}</span>
        {typeof native.score === 'number' ? (
          <Badge>
            {fill(strings.sandboxReportPanel.scoreScoreMaxscore, {
              score: native.score,
              maxscore: native.max_score ?? 100,
            })}
          </Badge>
        ) : null}
        {typeof native.confidence === 'number' ? (
          <Badge>
            {fill(strings.sandboxReportPanel.confidenceConfidenceMaxconfidence, {
              confidence: native.confidence,
              maxconfidence: native.max_confidence ?? 5,
            })}
          </Badge>
        ) : null}
        {native.screenshot_count ? (
          <Badge>
            {fill(strings.sandboxReportPanel.screenshotcountScreenshots, {
              screenshotcount: native.screenshot_count,
            })}
          </Badge>
        ) : null}
      </div>

      {native.system || native.started ? (
        <p className="text-xs text-muted">
          {[native.product, native.started, native.system].filter(Boolean).join(' · ')}
        </p>
      ) : null}

      {signatures.length > 0 ? (
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-wide text-muted">
            {fill(strings.sandboxReportPanel.signaturesCount, { count: signatures.length })}
          </p>
          <ul className="space-y-1 text-sm">
            {signatures.map((signature, index) => (
              <li key={`${signature.name ?? ''}-${index}`}>
                <span className="font-medium">
                  {signature.name ?? strings.sandboxReportPanel.unnamed}
                </span>
                {signature.severity ? (
                  <span className="ml-2 text-xs text-muted">
                    {fill(strings.sandboxReportPanel.severitySeverity, {
                      severity: signature.severity,
                    })}
                  </span>
                ) : null}
                {signature.description ? (
                  <span className="block text-xs text-muted">{signature.description}</span>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
        <ValueList title={strings.sandboxReportPanel.maliciousIpsIoc} values={native.iocs?.ips} />
        <ValueList
          title={strings.sandboxReportPanel.maliciousDomainsIoc}
          values={native.iocs?.domains}
        />
        <ValueList title={strings.sandboxReportPanel.maliciousUrlsIoc} values={native.iocs?.urls} />
        <ValueList
          title={strings.sandboxReportPanel.maliciousHashesIoc}
          values={native.iocs?.hashes}
        />
        <ValueList title={strings.sandboxReportPanel.ipsSeen} values={native.ips} />
        <ValueList title={strings.sandboxReportPanel.domainsSeen} values={native.domains} />
        <ValueList title={strings.sandboxReportPanel.urlsSeen} values={native.urls} />
      </div>

      {files.length > 0 ? (
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-wide text-muted">
            {strings.sandboxReportPanel.storedFiles}
          </p>
          <ul className="space-y-1">
            {files.map((file) => (
              <li key={file.id} className="flex flex-wrap items-center gap-2 text-sm">
                <span>{KIND_LABEL[file.kind] ?? file.kind}</span>
                <span className="text-xs text-muted">
                  {file.name} · {formatSize(file.size)}
                </span>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => void apiDownload(`/jobs/${jobId}/artifacts/${file.id}`, file.name)}
                >
                  <Download className="h-3.5 w-3.5" aria-hidden />{' '}
                  {strings.sandboxReportPanel.download}
                </Button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {unavailable.length > 0 ? (
        <p className="text-xs text-muted">
          {fill(strings.sandboxReportPanel.notProvidedByThisJoeSandboxPlanOrApi, {
            unavailable: unavailable.map(([kind]) => KIND_LABEL[kind] ?? kind).join(', '),
          })}
        </p>
      ) : null}
    </div>
  );
}
