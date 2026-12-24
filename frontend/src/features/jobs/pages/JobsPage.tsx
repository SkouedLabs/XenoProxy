/**
 * Team job history.
 *
 * Filters, sort and pagination live in the query string, so the back button and a
 * shared link restore the exact same view.
 */

import { useQuery } from '@tanstack/react-query';
import { ChevronLeft, ChevronRight, Radar, Search, SlidersHorizontal, X } from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Input,
  Select,
  TableSkeleton,
} from '@/components/ui';
import {
  JobStatusBadge,
  ObservableTypeBadge,
  VERDICT_RAIL,
  VerdictBadge,
} from '@/components/ui/verdict';
import { Author } from '../components/Author';
import { ApiError } from '@/lib/api-client';
import { formatRelative } from '@/lib/format';
import { XenoScoreChip } from '@/components/ui/XenoScoreBadge';
import { fill, rich, strings } from '@/lib/i18n';
import type { JobStatus, ObservableType, Verdict } from '@/lib/types';
import { jobsApi } from '../api';

const PAGE_SIZES = [25, 50, 100];

const FILTER_KEYS = ['search', 'status', 'verdict', 'observable_type', 'tag'] as const;

const FILTER_LABELS: Record<(typeof FILTER_KEYS)[number], string> = {
  search: strings.common.observable,
  status: strings.jobsPage.status,
  verdict: strings.common.verdict,
  observable_type: strings.common.type,
  tag: strings.jobsPage.tag,
};

export function JobsPage() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();

  const page = Number(params.get('page') ?? '1');
  const pageSize = Number(params.get('page_size') ?? '25');
  const search = params.get('search') ?? '';
  const status = params.get('status') ?? '';
  const verdict = params.get('verdict') ?? '';
  const observableType = params.get('observable_type') ?? '';
  const tag = params.get('tag') ?? '';

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== 'page') next.delete('page');
    setParams(next, { replace: true });
  }

  function clearFilters() {
    const next = new URLSearchParams(params);
    for (const key of FILTER_KEYS) next.delete(key);
    next.delete('page');
    setParams(next, { replace: true });
  }

  const active = FILTER_KEYS.map((key) => ({ key, value: params.get(key) ?? '' })).filter(
    (entry) => entry.value !== '',
  );

  const query = useQuery({
    queryKey: ['jobs', { page, pageSize, search, status, verdict, observableType, tag }],
    queryFn: () =>
      jobsApi.list({
        page,
        page_size: pageSize,
        ...(search ? { search } : {}),
        ...(status ? { status } : {}),
        ...(verdict ? { verdict } : {}),
        ...(observableType ? { observable_type: observableType } : {}),
        ...(tag ? { tag } : {}),
      }),
    refetchInterval: 15_000,
  });

  const totalPages = query.data ? Math.max(1, Math.ceil(query.data.total / pageSize)) : 1;
  const first = query.data && query.data.total > 0 ? (page - 1) * pageSize + 1 : 0;
  const last = query.data ? Math.min(page * pageSize, query.data.total) : 0;

  return (
    <div>
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.jobs]}
        title={strings.common.jobs}
        description={strings.jobsPage.everyAnalysisRunByTheTeamWithIts}
        actions={
          <Button
            variant="primary"
            onClick={() => navigate('/scan')}
            icon={<Radar className="h-4 w-4" aria-hidden />}
          >
            {strings.common.newScan}
          </Button>
        }
      />

      {/* One toolbar rather than a panel of labelled fields: filtering a list
          is a quick adjustment, not a form to fill in. */}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-56 flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint"
            aria-hidden
          />
          <Input
            id="filter-search"
            aria-label={strings.jobsPage.searchByObservable}
            defaultValue={search}
            placeholder={strings.jobsPage.searchAnObservable}
            className="rounded-pill pl-9"
            onKeyDown={(event) => {
              if (event.key === 'Enter') setParam('search', event.currentTarget.value.trim());
            }}
            onBlur={(event) => setParam('search', event.currentTarget.value.trim())}
          />
        </div>

        <Select
          aria-label={strings.jobsPage.filterByObservableType}
          value={observableType}
          onChange={(event) => setParam('observable_type', event.target.value)}
          className="w-auto min-w-32"
        >
          <option value="">{strings.jobsPage.allTypes}</option>
          {(
            ['ip', 'domain', 'url', 'hash', 'phone', 'crypto', 'generic'] satisfies ObservableType[]
          ).map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </Select>

        <Select
          aria-label={strings.jobsPage.filterByVerdict}
          value={verdict}
          onChange={(event) => setParam('verdict', event.target.value)}
          className="w-auto min-w-36"
        >
          <option value="">{strings.jobsPage.allVerdicts}</option>
          {(['clean', 'suspicious', 'malicious', 'unknown'] satisfies Verdict[]).map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </Select>

        <Select
          aria-label={strings.jobsPage.filterByStatus}
          value={status}
          onChange={(event) => setParam('status', event.target.value)}
          className="w-auto min-w-36"
        >
          <option value="">{strings.jobsPage.allStatuses}</option>
          {(
            ['PENDING', 'RUNNING', 'SUCCESS', 'PARTIAL_FAILURE', 'FAILED'] satisfies JobStatus[]
          ).map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </Select>

        <Input
          aria-label={strings.jobsPage.filterByTag}
          defaultValue={tag}
          placeholder={strings.jobsPage.tag}
          className="w-auto min-w-28 rounded-pill"
          onKeyDown={(event) => {
            if (event.key === 'Enter') setParam('tag', event.currentTarget.value.trim());
          }}
          onBlur={(event) => setParam('tag', event.currentTarget.value.trim())}
        />
      </div>

      {active.length > 0 ? (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <SlidersHorizontal className="h-3.5 w-3.5 text-faint" aria-hidden />
          {active.map((entry) => (
            <button
              key={entry.key}
              type="button"
              onClick={() => setParam(entry.key, '')}
              className="group inline-flex items-center gap-1.5 rounded-pill border border-primary-border bg-primary-soft px-2.5 py-0.5 text-xs font-medium text-primary transition-colors duration-fast ease-out hover:border-primary"
            >
              <span className="text-faint">{FILTER_LABELS[entry.key]}</span>
              {entry.value}
              <X className="h-3 w-3" aria-hidden />
              <span className="sr-only">{strings.jobsPage.removeThisFilter}</span>
            </button>
          ))}
          <Button variant="ghost" size="sm" onClick={clearFilters}>
            {strings.jobsPage.clearAll}
          </Button>
        </div>
      ) : null}

      <Card bodyClassName="p-0">
        {query.isLoading ? (
          <TableSkeleton rows={6} columns={6} />
        ) : query.error ? (
          <div className="p-4">
            <ErrorBanner
              message={
                query.error instanceof ApiError
                  ? query.error.message
                  : strings.jobsPage.theJobsCouldNotBeLoaded
              }
              requestId={query.error instanceof ApiError ? query.error.requestId : undefined}
              onRetry={() => void query.refetch()}
            />
          </div>
        ) : !query.data || query.data.items.length === 0 ? (
          <EmptyState
            icon={<Radar className="h-5 w-5" aria-hidden />}
            title={
              active.length > 0
                ? strings.jobsPage.noJobMatchesTheseFilters
                : strings.jobsPage.noJobYet
            }
            description={
              active.length > 0
                ? strings.jobsPage.tryRemovingAFilterOrWidenThe
                : strings.jobsPage.submitAnObservableToStartBuildingThe
            }
            action={
              active.length > 0 ? (
                <Button onClick={clearFilters}>{strings.jobsPage.clearTheFilters}</Button>
              ) : (
                <Button variant="primary" onClick={() => navigate('/scan')}>
                  {strings.common.newScan}
                </Button>
              )
            }
          />
        ) : (
          <>
            <div
              className="relative overflow-x-auto"
              role="region"
              aria-label={strings.jobsPage.jobsTable}
              tabIndex={0}
            >
              <table className="w-full min-w-[62rem] table-fixed text-sm">
                <caption className="sr-only">{strings.jobsPage.teamAnalysisJobs}</caption>
                <thead>
                  <tr className="border-b border-border text-xs font-medium text-faint">
                    <th scope="col" className="px-4 py-2.5 text-left">
                      {strings.common.observable}
                    </th>
                    <th scope="col" className="w-24 px-3 py-2.5 text-left">
                      {strings.common.type}
                    </th>
                    <th scope="col" className="w-60 px-3 py-2.5 text-left">
                      {strings.common.verdict}
                    </th>
                    <th scope="col" className="w-28 px-3 py-2.5 text-left">
                      {strings.jobsPage.status}
                    </th>
                    <th scope="col" className="w-20 px-3 py-2.5 text-left">
                      {strings.jobsPage.sources}
                    </th>
                    <th scope="col" className="w-40 px-3 py-2.5 text-left">
                      {strings.jobsPage.requestedBy}
                    </th>
                    <th scope="col" className="w-36 px-4 py-2.5 text-left">
                      {strings.jobsPage.created}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.items.map((job) => (
                    <tr
                      key={job.id}
                      onClick={() => navigate(`/jobs/${job.id}`)}
                      className="group cursor-pointer border-b border-border-subtle transition-colors duration-fast ease-out last:border-0 hover:bg-surface-hover"
                    >
                      <td className="relative overflow-hidden py-2.5 pl-4 pr-3">
                        <span
                          className={`absolute inset-y-0 left-0 w-[3px] ${VERDICT_RAIL[job.verdict]}`}
                          aria-hidden
                        />
                        <span
                          className="block truncate font-mono text-xs text-content group-hover:text-primary"
                          title={job.observable_value}
                        >
                          {job.observable_value}
                        </span>
                        {job.file_name ? (
                          <span className="block truncate text-xs text-muted" title={job.file_name}>
                            {job.file_name}
                          </span>
                        ) : null}
                        {job.tags.length > 0 ? (
                          <span className="mt-1.5 flex flex-wrap gap-1">
                            {job.tags.slice(0, 4).map((entry) => (
                              <Badge key={entry} className="max-w-full">
                                <span className="truncate" title={entry}>
                                  {entry}
                                </span>
                              </Badge>
                            ))}
                          </span>
                        ) : null}
                      </td>
                      <td className="px-3 py-2.5">
                        <ObservableTypeBadge type={job.observable_type} />
                      </td>
                      <td className="px-3 py-2.5">
                        <span className="flex items-center gap-1 whitespace-nowrap">
                          <VerdictBadge verdict={job.verdict} />
                          <XenoScoreChip score={job.xeno_score} />
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        <JobStatusBadge status={job.status} />
                      </td>
                      <td className="px-3 py-2.5 text-left text-muted">{job.analyzer_count}</td>
                      <td className="px-3 py-2.5">
                        <Author
                          name={job.requested_by_name}
                          origin={job.origin}
                          address={job.submitter_ip}
                        />
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-muted">
                        {formatRelative(job.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-3">
              <p className="text-xs text-muted">
                {rich(strings.jobsPage.spanOfTotal, {
                  span: (
                    <span className="font-medium text-content">
                      {first}–{last}
                    </span>
                  ),
                  total: query.data.total,
                })}
              </p>
              <div className="flex items-center gap-2">
                <Select
                  aria-label={strings.jobsPage.jobsPerPage}
                  value={String(pageSize)}
                  onChange={(event) => setParam('page_size', event.target.value)}
                  className="w-auto"
                >
                  {PAGE_SIZES.map((size) => (
                    <option key={size} value={size}>
                      {fill(strings.jobsPage.sizePerPage, { size })}
                    </option>
                  ))}
                </Select>
                <Button
                  size="sm"
                  aria-label={strings.jobsPage.previousPage}
                  disabled={page <= 1}
                  onClick={() => setParam('page', String(page - 1))}
                  icon={<ChevronLeft className="h-4 w-4" aria-hidden />}
                />
                <span className="text-xs text-muted">
                  {page} / {totalPages}
                </span>
                <Button
                  size="sm"
                  aria-label={strings.jobsPage.nextPage}
                  disabled={page >= totalPages}
                  onClick={() => setParam('page', String(page + 1))}
                  icon={<ChevronRight className="h-4 w-4" aria-hidden />}
                />
              </div>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
