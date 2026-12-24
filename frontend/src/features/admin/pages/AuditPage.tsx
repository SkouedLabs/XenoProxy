/** Audit trail with hash-chain verification. */

import { useMutation, useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Input, TableSkeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { formatDateTime } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import { adminApi } from '../api';

export function AuditPage() {
  const [params, setParams] = useSearchParams();
  const toast = useToast();
  const page = Number(params.get('page') ?? '1');
  const action = params.get('action') ?? '';

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== 'page') next.delete('page');
    setParams(next, { replace: true });
  }

  const query = useQuery({
    queryKey: ['admin', 'audit', page, action],
    queryFn: () => adminApi.audit(page, 50, action || undefined),
  });

  const verifyMutation = useMutation({
    mutationFn: adminApi.verifyAudit,
    onSuccess: (result) => {
      if (result.details.valid) {
        toast.success(
          result.message,
          fill(strings.auditPage.checkedEntriesChecked, { checked: result.details.checked }),
        );
      } else {
        toast.error(result.message, strings.auditPage.theTrailHasBeenAlteredInvestigate);
      }
    },
    onError: (error) => {
      toast.error(
        strings.auditPage.theVerificationFailed,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const totalPages = query.data ? Math.max(1, Math.ceil(query.data.total / 50)) : 1;

  return (
    <div>
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.auditPage.audit]}
        title={strings.auditPage.auditTrail}
        description={strings.auditPage.appendOnlyRecordOfSignInsCredential}
        actions={
          <Button
            variant="primary"
            loading={verifyMutation.isPending}
            onClick={() => verifyMutation.mutate()}
            icon={<ShieldCheck className="h-4 w-4" aria-hidden />}
          >
            {strings.auditPage.verifyTheChain}
          </Button>
        }
      />

      <Card className="mb-4">
        <div className="p-4 sm:max-w-xs">
          <label className="field-label" htmlFor="audit-action">
            {strings.auditPage.action}
          </label>
          <Input
            id="audit-action"
            defaultValue={action}
            placeholder={strings.auditPage.analyzerSecretSet}
            onBlur={(event) => setParam('action', event.currentTarget.value.trim())}
          />
        </div>
      </Card>

      <Card>
        {query.isLoading ? (
          <TableSkeleton rows={8} columns={6} />
        ) : query.error ? (
          <div className="p-4">
            <ErrorBanner
              message={
                query.error instanceof ApiError
                  ? query.error.message
                  : strings.auditPage.theAuditTrailCouldNotBeLoaded
              }
              onRetry={() => void query.refetch()}
            />
          </div>
        ) : (
          <>
            <div
              className="overflow-x-auto"
              role="region"
              aria-label={strings.auditPage.auditTable}
              tabIndex={0}
            >
              <table className="w-full text-sm">
                <caption className="sr-only">{strings.auditPage.auditEvents}</caption>
                <thead>
                  <tr className="border-b border-border text-xs font-medium text-faint">
                    <th scope="col" className="table-cell">
                      #
                    </th>
                    <th scope="col" className="table-cell">
                      {strings.auditPage.when}
                    </th>
                    <th scope="col" className="table-cell">
                      {strings.auditPage.action}
                    </th>
                    <th scope="col" className="table-cell">
                      {strings.auditPage.actor}
                    </th>
                    <th scope="col" className="table-cell">
                      {strings.auditPage.target}
                    </th>
                    <th scope="col" className="table-cell">
                      {strings.auditPage.sourceIp}
                    </th>
                    <th scope="col" className="table-cell">
                      {strings.auditPage.outcome}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {(query.data?.items ?? []).map((event) => (
                    <tr key={event.seq}>
                      <td className="table-cell font-mono text-xs text-muted">{event.seq}</td>
                      <td className="table-cell text-xs">{formatDateTime(event.occurred_at)}</td>
                      <td className="table-cell font-mono text-xs">{event.action}</td>
                      <td className="table-cell text-xs">{event.actor}</td>
                      <td className="table-cell font-mono text-xs text-muted">
                        {event.target ?? '—'}
                      </td>
                      <td className="table-cell font-mono text-xs text-muted">
                        {event.ip_address ?? '—'}
                      </td>
                      <td className="table-cell">
                        <Badge tone={event.outcome === 'success' ? 'success' : 'danger'}>
                          {event.outcome}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between gap-3 border-t border-border p-3">
              <p className="text-xs text-muted">
                {fill(strings.auditPage.totalEventSPagePageOfTotalpages, {
                  total: query.data?.total ?? 0,
                  page,
                  totalPages,
                })}
              </p>
              <div className="flex gap-2">
                <Button disabled={page <= 1} onClick={() => setParam('page', String(page - 1))}>
                  {strings.auditPage.previous}
                </Button>
                <Button
                  disabled={page >= totalPages}
                  onClick={() => setParam('page', String(page + 1))}
                >
                  {strings.auditPage.next}
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
