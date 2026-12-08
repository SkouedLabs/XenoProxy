/** Every indicator of compromise compiled from the analyses, and how to sync them elsewhere. */

import { useQuery } from '@tanstack/react-query';
import { Copy, Fingerprint } from 'lucide-react';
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
} from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { VerdictBadge } from '@/components/ui/verdict';
import { ApiError, api } from '@/lib/api-client';
import { formatDateTime } from '@/lib/format';
import type { IocList } from '@/lib/types';

const PAGE_SIZE = 50;

type Days = '7' | '30' | '90';
type Kind = 'all' | 'ip' | 'domain' | 'url' | 'hash';
type MinVerdict = 'suspicious' | 'malicious';

const ORIGIN_LABEL: Record<string, string> = {
  observable: 'Observable',
  related: 'Related',
  score: 'Xeno-Score',
};

function CopyLine({ label, path }: { label: string; path: string }) {
  const toast = useToast();
  const url = `${window.location.origin}${path}`;
  const copy = () => {
    void navigator.clipboard
      .writeText(url)
      .then(() => toast.success('Address copied'))
      .catch(() => toast.error('The address could not be copied'));
  };
  return (
    <div className="flex items-center justify-between gap-3 py-1.5">
      <div className="min-w-0">
        <p className="text-xs font-medium text-muted">{label}</p>
        <p className="[overflow-wrap:anywhere] font-mono text-xs">{url}</p>
      </div>
      <Button
        variant="ghost"
        size="sm"
        aria-label={`Copy the ${label} address`}
        icon={<Copy className="h-4 w-4" aria-hidden />}
        onClick={copy}
      />
    </div>
  );
}

export function IocsPage() {
  const [days, setDays] = useState<Days>('30');
  const [kind, setKind] = useState<Kind>('all');
  const [minVerdict, setMinVerdict] = useState<MinVerdict>('suspicious');
  const [offset, setOffset] = useState(0);

  const query = useQuery({
    queryKey: ['iocs', days, kind, minVerdict, offset],
    queryFn: () =>
      api.get<IocList>('/iocs', {
        days: Number(days),
        type: kind === 'all' ? undefined : kind,
        min_verdict: minVerdict,
        limit: PAGE_SIZE,
        offset,
      }),
  });

  const reset = <T,>(set: (value: T) => void) => (value: T) => {
    setOffset(0);
    set(value);
  };
  const data = query.data;

  return (
    <div className="mx-auto max-w-6xl">
      <PageHeader
        breadcrumb={['Home', 'IOCs']}
        title="Indicators of compromise"
        description="IPs, domains, URLs and hashes compiled from your analyses at TLP CLEAR, GREEN or AMBER. They are computed when read, so they always match the jobs."
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Segmented<Days>
          label="Period"
          value={days}
          onChange={reset(setDays)}
          options={[
            { value: '7', label: '7 days' },
            { value: '30', label: '30 days' },
            { value: '90', label: '90 days' },
          ]}
        />
        <Segmented<Kind>
          label="Type"
          value={kind}
          onChange={reset(setKind)}
          options={[
            { value: 'all', label: 'All' },
            { value: 'ip', label: 'IP' },
            { value: 'domain', label: 'Domain' },
            { value: 'url', label: 'URL' },
            { value: 'hash', label: 'Hash' },
          ]}
        />
        <Segmented<MinVerdict>
          label="Minimum verdict"
          value={minVerdict}
          onChange={reset(setMinVerdict)}
          options={[
            { value: 'suspicious', label: 'Suspicious +' },
            { value: 'malicious', label: 'Malicious' },
          ]}
        />
        {data ? (
          <Badge>
            {data.total} indicator{data.total === 1 ? '' : 's'}
          </Badge>
        ) : null}
      </div>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1.8fr)_minmax(0,1fr)]">
        <Card className="min-w-0" bodyClassName="min-w-0 p-0">
          {query.isLoading ? (
            <div className="p-4">
              <Skeleton className="h-40" />
            </div>
          ) : query.error || !data ? (
            <div className="p-4">
              <ErrorBanner
                message={
                  query.error instanceof ApiError
                    ? query.error.message
                    : 'The indicators could not be loaded.'
                }
                onRetry={() => void query.refetch()}
              />
            </div>
          ) : data.items.length === 0 ? (
            <EmptyState
              icon={<Fingerprint className="h-5 w-5" aria-hidden />}
              title="No indicator for these filters"
              description="Only observables with a suspicious or malicious verdict, and what their analyzers reported, are listed."
            />
          ) : (
            <>
              <div className="max-w-full overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-border-subtle text-xs uppercase tracking-wide text-faint">
                    <tr>
                      <th className="px-4 py-2 font-medium">Indicator</th>
                      <th className="px-3 py-2 font-medium">Verdict</th>
                      <th className="px-3 py-2 font-medium">Source</th>
                      <th className="px-3 py-2 font-medium">Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((item) => (
                      <tr
                        key={`${item.type}:${item.value}`}
                        className="border-b border-border-subtle last:border-0"
                      >
                        <td className="px-4 py-2">
                          <p className="[overflow-wrap:anywhere] font-mono text-xs">{item.value}</p>
                          <p className="mt-0.5 text-xs text-faint">
                            {item.type}
                            {item.score !== null ? ` · score ${item.score}` : ''}
                            {item.job_ids.length > 0 ? (
                              <>
                                {' · '}
                                <Link className="underline" to={`/jobs/${item.job_ids[0]}`}>
                                  {item.job_ids.length} job{item.job_ids.length === 1 ? '' : 's'}
                                </Link>
                              </>
                            ) : null}
                          </p>
                        </td>
                        <td className="px-3 py-2">
                          <VerdictBadge verdict={item.verdict} />
                        </td>
                        <td className="px-3 py-2">
                          <p className="text-xs">{item.sources.join(', ') || '—'}</p>
                          <p className="mt-0.5 text-xs text-faint">
                            {ORIGIN_LABEL[item.origin] ?? item.origin}
                          </p>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 text-xs text-muted">
                          {formatDateTime(item.last_seen)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="flex items-center justify-between gap-3 px-4 py-3">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  Previous
                </Button>
                <span className="text-xs text-muted">
                  {offset + 1}–{offset + data.items.length} of {data.total}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={data.next_offset === null}
                  onClick={() => setOffset(data.next_offset ?? offset)}
                >
                  Next
                </Button>
              </div>
            </>
          )}
        </Card>

        <Card
          className="min-w-0"
          title="Sync elsewhere"
          description="Authenticated with a token that may export jobs. The filters of this page apply as query parameters."
        >
          <CopyLine label="JSON (RefExposer, scripts)" path="/api/v1/iocs" />
          <CopyLine label="STIX 2.1 bundle" path="/api/v1/iocs/stix" />
          <CopyLine label="TAXII 2.1 discovery (OpenCTI)" path="/api/v1/taxii2/" />
          <p className="mt-3 text-xs text-muted">
            Each indicator keeps the same STIX identifier from one pull to the next, so a platform
            updates its record instead of adding a duplicate. Use <code>since</code> or{' '}
            <code>added_after</code> to fetch only what changed.
          </p>
        </Card>
      </div>
    </div>
  );
}
