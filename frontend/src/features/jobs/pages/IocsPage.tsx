/** Every indicator of compromise compiled from the analyses, and how to sync them elsewhere. */

import { useQuery } from '@tanstack/react-query';
import { Copy, Fingerprint } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, EmptyState, ErrorBanner, Segmented, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { VerdictBadge } from '@/components/ui/verdict';
import { ApiError, api } from '@/lib/api-client';
import { formatDateTime } from '@/lib/format';
import { fill, rich, strings } from '@/lib/i18n';
import type { IocList } from '@/lib/types';

const PAGE_SIZE = 50;

type Days = '7' | '30' | '90';
type Kind = 'all' | 'ip' | 'domain' | 'url' | 'hash';
type MinVerdict = 'suspicious' | 'malicious';

const ORIGIN_LABEL: Record<string, string> = {
  observable: strings.common.observable,
  related: strings.iocsPage.related,
  score: strings.common.xenoScore,
};

function CopyLine({ label, path }: { label: string; path: string }) {
  const toast = useToast();
  const url = `${window.location.origin}${path}`;
  const copy = () => {
    void navigator.clipboard
      .writeText(url)
      .then(() => toast.success(strings.iocsPage.addressCopied))
      .catch(() => toast.error(strings.iocsPage.theAddressCouldNotBeCopied));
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
        aria-label={fill(strings.iocsPage.copyTheLabelAddress, { label })}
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

  const reset =
    <T,>(set: (value: T) => void) =>
    (value: T) => {
      setOffset(0);
      set(value);
    };
  const data = query.data;

  return (
    <div className="w-full min-w-0">
      <PageHeader
        breadcrumb={[strings.common.home, 'IOCs']}
        title={strings.iocsPage.indicatorsOfCompromise}
        description={strings.iocsPage.ipsDomainsUrlsAndHashesCompiledFrom}
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Segmented<Days>
          label={strings.iocsPage.period}
          value={days}
          onChange={reset(setDays)}
          options={[
            { value: '7', label: strings.common.n7Days },
            { value: '30', label: strings.common.n30Days },
            { value: '90', label: strings.iocsPage.n90Days },
          ]}
        />
        <Segmented<Kind>
          label={strings.common.type}
          value={kind}
          onChange={reset(setKind)}
          options={[
            { value: 'all', label: strings.iocsPage.all },
            { value: 'ip', label: strings.iocsPage.ip },
            { value: 'domain', label: strings.iocsPage.domain },
            { value: 'url', label: strings.iocsPage.url },
            { value: 'hash', label: strings.iocsPage.hash },
          ]}
        />
        <Segmented<MinVerdict>
          label={strings.iocsPage.minimumVerdict}
          value={minVerdict}
          onChange={reset(setMinVerdict)}
          options={[
            { value: 'suspicious', label: strings.iocsPage.suspicious },
            { value: 'malicious', label: strings.common.malicious },
          ]}
        />
        {data ? (
          <Badge>
            {fill(
              data.total === 1 ? strings.iocsPage.totalIndicator : strings.iocsPage.totalIndicators,
              { total: data.total },
            )}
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
                    : strings.iocsPage.theIndicatorsCouldNotBeLoaded
                }
                onRetry={() => void query.refetch()}
              />
            </div>
          ) : data.items.length === 0 ? (
            <EmptyState
              icon={<Fingerprint className="h-5 w-5" aria-hidden />}
              title={strings.iocsPage.noIndicatorForTheseFilters}
              description={strings.iocsPage.onlyObservablesWithASuspiciousOr}
            />
          ) : (
            <>
              <div className="max-w-full overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-border-subtle text-xs uppercase tracking-wide text-faint">
                    <tr>
                      <th className="px-4 py-2 font-medium">{strings.iocsPage.indicator}</th>
                      <th className="px-3 py-2 font-medium">{strings.common.verdict}</th>
                      <th className="px-3 py-2 font-medium">{strings.common.source}</th>
                      <th className="px-3 py-2 font-medium">{strings.iocsPage.lastSeen}</th>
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
                            {item.score !== null
                              ? fill(strings.iocsPage.scoreScore, { score: item.score })
                              : ''}
                            {item.job_ids.length > 0 ? (
                              <>
                                {' · '}
                                <Link className="underline" to={`/jobs/${item.job_ids[0]}`}>
                                  {fill(
                                    item.job_ids.length === 1
                                      ? strings.iocsPage.countJob
                                      : strings.iocsPage.countJobs,
                                    { count: item.job_ids.length },
                                  )}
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
                  {strings.iocsPage.previous}
                </Button>
                <span className="text-xs text-muted">
                  {fill(strings.iocsPage.offsetOffset2OfTotal, {
                    offset: offset + 1,
                    offset2: offset + data.items.length,
                    total: data.total,
                  })}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={data.next_offset === null}
                  onClick={() => setOffset(data.next_offset ?? offset)}
                >
                  {strings.iocsPage.next}
                </Button>
              </div>
            </>
          )}
        </Card>

        <Card
          className="min-w-0"
          title={strings.iocsPage.syncElsewhere}
          description={strings.iocsPage.authenticatedWithATokenThatMayExport}
        >
          <CopyLine label={strings.iocsPage.jsonRefexposerScripts} path="/api/v1/iocs" />
          <CopyLine label={strings.iocsPage.stix21Bundle} path="/api/v1/iocs/stix" />
          <CopyLine label={strings.iocsPage.taxii21DiscoveryOpencti} path="/api/v1/taxii2/" />
          <p className="mt-3 text-xs text-muted">
            {rich(strings.iocsPage.eachIndicatorKeepsTheSameStix, {
              code: <code>since</code>,
              code2: <code>added_after</code>,
            })}
          </p>
        </Card>
      </div>
    </div>
  );
}
