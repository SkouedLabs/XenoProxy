/**
 * Public submission page.
 *
 * Same look as the analyst's "New scan" page, without the workspace: no sidebar,
 * one field to check an observable, the caller's remaining allowance, and only the
 * result of the submission made in this tab. The result follows the analysis live
 * until every source has answered; nothing needs a refresh.
 *
 * The recent checks of this browser are listed below the form. The list lives in this
 * browser only: the server keys submissions by a random identifier and never by the
 * address or the account, so nothing identifies the person on the server side.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, CircleAlert, Clock, Loader2, LogIn, Send, XCircle } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';

import { useAuth } from '@/app/auth-context';
import { Badge, Button, Card, ErrorBanner, Input, Skeleton } from '@/components/ui';
import { LogoMark } from '@/components/ui/Logo';
import { LegalBanner } from '@/components/ui/LegalBanner';
import { ObservableTypeBadge, VerdictBadge } from '@/components/ui/verdict';
import { useLegalBanners } from '@/features/legal/useLegalBanners';
import { ApiError, api } from '@/lib/api-client';
import { fill, rich, strings } from '@/lib/i18n';
import type { Verdict } from '@/lib/types';

import { PublicApiDoc } from './PublicApiDoc';

interface PublicQuota {
  limit: number;
  remaining: number;
  window_seconds: number;
  reset_seconds: number;
}

interface PublicSource {
  name: string;
  status: string;
  verdict: string;
}

interface PublicSubmission {
  id: string;
  value: string;
  type: string;
  status: string;
  verdict: string;
  created_at: string | null;
  finished_at: string | null;
  sources: PublicSource[];
}

// The API sends enum members by name, in upper case.
const WAITING = new Set(['PENDING', 'RUNNING']);
const STORAGE_KEY = 'xenoproxy.public.submission';
const HISTORY_KEY = 'xenoproxy.public.history';
const HISTORY_LIMIT = 10;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const POLL_MS = 1500;

interface HistoryEntry {
  id: string;
  value: string;
  at: string;
}

const SOURCE_LABEL: Record<string, string> = {
  PENDING: 'waiting',
  RUNNING: 'checking',
  SUCCESS: 'answered',
  FAILED: 'unavailable',
  SKIPPED: strings.publicPage.notChecked,
  KILLED: 'stopped',
};

function readStoredId(): string | null {
  try {
    return window.sessionStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function storeId(id: string | null): void {
  try {
    if (id) window.sessionStorage.setItem(STORAGE_KEY, id);
    else window.sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Without storage the result is simply not kept across a reload.
  }
}

function isHistoryEntry(entry: unknown): entry is HistoryEntry {
  if (typeof entry !== 'object' || entry === null) return false;
  const candidate = entry as Record<string, unknown>;
  return (
    typeof candidate.id === 'string' &&
    UUID_PATTERN.test(candidate.id) &&
    typeof candidate.value === 'string' &&
    typeof candidate.at === 'string'
  );
}

function readHistory(): HistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter(isHistoryEntry).slice(0, HISTORY_LIMIT) : [];
  } catch {
    return [];
  }
}

function writeHistory(entries: HistoryEntry[]): void {
  try {
    if (entries.length > 0) window.localStorage.setItem(HISTORY_KEY, JSON.stringify(entries));
    else window.localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Without storage the history is simply not kept across a visit.
  }
}

function formatWhen(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString('en-US');
}

function formatReset(seconds: number): string {
  const minutes = Math.max(1, Math.ceil(seconds / 60));
  return minutes >= 60 ? `${Math.ceil(minutes / 60)} h` : `${minutes} min`;
}

function describe(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 404) return strings.publicPage.publicSubmissionIsNotAvailableOnThis;
    if (error.status === 403) return strings.publicPage.publicSubmissionIsNotOpenToYour;
    if (error.status === 429) return strings.publicPage.youHaveUsedYourAllowanceForThisHour;
    return error.message;
  }
  return strings.publicPage.somethingWentWrongTryAgain;
}

const KNOWN_VERDICTS = new Set<string>(['clean', 'suspicious', 'malicious']);

function asVerdict(value: string): Verdict {
  return KNOWN_VERDICTS.has(value) ? (value as Verdict) : 'unknown';
}

function StatusLine({ submission }: { submission: PublicSubmission }) {
  const total = submission.sources.length;
  const done = submission.sources.filter((source) => !WAITING.has(source.status)).length;

  if (WAITING.has(submission.status)) {
    return (
      <p className="flex items-center gap-2 text-sm text-muted" role="status">
        <Loader2 className="h-4 w-4 animate-spin text-primary" aria-hidden />
        {total === 0
          ? strings.publicPage.startingTheAnalysis
          : fill(strings.publicPage.checkingTheSourcesDoneOfTotal, { done, total })}
      </p>
    );
  }
  if (submission.status === 'SUCCESS') {
    return (
      <p className="flex items-center gap-2 text-sm text-success" role="status">
        <CheckCircle2 className="h-4 w-4" aria-hidden /> {strings.publicPage.analysisComplete}
      </p>
    );
  }
  if (submission.status === 'KILLED' || submission.status === 'FAILED') {
    return (
      <p className="flex items-center gap-2 text-sm text-danger" role="status">
        <XCircle className="h-4 w-4" aria-hidden /> {strings.publicPage.theAnalysisCouldNotFinish}
      </p>
    );
  }
  return (
    <p className="flex items-center gap-2 text-sm text-warning" role="status">
      <CircleAlert className="h-4 w-4" aria-hidden />{' '}
      {strings.publicPage.someSourcesCouldNotBeReached}
    </p>
  );
}

export function PublicPage() {
  const { user } = useAuth();
  const banner = useLegalBanners();
  const queryClient = useQueryClient();
  const [value, setValue] = useState('');
  const [submissionId, setSubmissionId] = useState<string | null>(readStoredId);
  const [history, setHistory] = useState<HistoryEntry[]>(readHistory);

  const quota = useQuery({
    queryKey: ['public', 'quota'],
    queryFn: () => api.get<PublicQuota>('/public/quota'),
    retry: false,
    staleTime: 0,
  });

  const result = useQuery({
    queryKey: ['public', 'submission', submissionId],
    queryFn: () => api.get<PublicSubmission>(`/public/submissions/${submissionId}`),
    enabled: submissionId !== null,
    retry: false,
    // Keep polling while the analysis runs, then stop: the result is final.
    refetchInterval: (query) => {
      const data = query.state.data;
      if (!data) return POLL_MS;
      return WAITING.has(data.status) ? POLL_MS : false;
    },
  });

  const submit = useMutation({
    mutationFn: (observable: string) =>
      api.post<PublicSubmission>('/public/submissions', { value: observable }),
    onSuccess: (created) => {
      storeId(created.id);
      setSubmissionId(created.id);
      const entry: HistoryEntry = {
        id: created.id,
        value: created.value,
        at: new Date().toISOString(),
      };
      setHistory((previous) => {
        const next = [entry, ...previous.filter((item) => item.id !== created.id)].slice(
          0,
          HISTORY_LIMIT,
        );
        writeHistory(next);
        return next;
      });
      queryClient.setQueryData(['public', 'submission', created.id], created);
      setValue('');
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: ['public', 'quota'] });
    },
  });

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = value.trim();
    if (trimmed) submit.mutate(trimmed);
  };

  const startOver = () => {
    storeId(null);
    setSubmissionId(null);
    queryClient.removeQueries({ queryKey: ['public', 'submission'] });
  };

  const unavailable = quota.error instanceof ApiError ? quota.error : null;
  const blocked = unavailable !== null && [403, 404].includes(unavailable.status);
  const exhausted = quota.data?.remaining === 0;

  // A stored id that no longer resolves is dropped rather than shown as an error.
  if (result.error instanceof ApiError && result.error.status === 404 && submissionId) {
    storeId(null);
    setSubmissionId(null);
    setHistory((previous) => {
      const next = previous.filter((item) => item.id !== submissionId);
      writeHistory(next);
      return next;
    });
  }

  const reopen = (id: string) => {
    storeId(id);
    setSubmissionId(id);
    queryClient.removeQueries({ queryKey: ['public', 'submission'] });
  };

  const clearHistory = () => {
    writeHistory([]);
    setHistory([]);
  };

  const data = result.data;
  const used = quota.data ? quota.data.limit - quota.data.remaining : 0;
  const busy = submit.isPending || (data !== undefined && WAITING.has(data.status));

  return (
    <div className="min-h-full bg-canvas text-text">
      <header className="glass sticky top-0 z-30 flex items-center justify-between border-b border-border px-4 py-3">
        <Link to="/public" className="flex items-center gap-2.5">
          <LogoMark size={28} />
          <span className="text-sm font-semibold">{strings.common.xenoproxy}</span>
        </Link>
        {user ? (
          <Link to="/scan" className="text-sm text-muted hover:text-text">
            {fill(strings.publicPage.displaynameWorkspace, {
              displayname: user.display_name ?? user.username,
            })}
          </Link>
        ) : (
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-sm hover:bg-surface-raised"
          >
            <LogIn size={14} aria-hidden="true" /> {strings.publicPage.signIn}
          </Link>
        )}
      </header>

      {!user && banner.data?.public_banner.enabled ? (
        <LegalBanner tone={banner.data.public_banner.tone} text={banner.data.public_banner.text} />
      ) : null}
      <main className="mx-auto max-w-3xl px-4 pb-24 pt-14">
        <section className="mb-7 text-center">
          <LogoMark size={44} className="mx-auto" />
          <h1 className="mt-3.5 text-3xl font-semibold">
            {rich(strings.publicPage.isItSpan, {
              span: <span className="text-gradient">{strings.publicPage.safe}</span>,
            })}
          </h1>
          <p className="mx-auto mt-2 max-w-xl text-sm text-muted">
            {strings.publicPage.pasteAnAddressADomainAUrlOrAFileHash}
          </p>

          {blocked ? (
            <div className="mx-auto mt-8 max-w-2xl text-left">
              <ErrorBanner message={describe(unavailable)} />
            </div>
          ) : (
            <form onSubmit={onSubmit} className="relative mx-auto mt-7 max-w-2xl">
              <Input
                value={value}
                onChange={(event) => setValue(event.target.value)}
                placeholder={strings.publicPage.n8888ExampleComHttpsExampleComPathA}
                aria-label={strings.publicPage.observableToCheck}
                maxLength={2048}
                spellCheck={false}
                disabled={exhausted || busy}
                className="h-14 pr-32 text-base"
              />
              <Button
                type="submit"
                className="absolute right-2 top-2 h-10"
                disabled={!value.trim() || exhausted || busy}
              >
                <Send className="h-4 w-4" aria-hidden />
                {submit.isPending ? strings.publicPage.sending : strings.publicPage.check}
              </Button>
            </form>
          )}

          {!blocked ? (
            <div
              className="mx-auto mt-4 flex max-w-2xl flex-col items-center gap-2 text-xs text-muted sm:flex-row sm:justify-between"
              aria-live="polite"
            >
              {quota.isLoading ? (
                <Skeleton className="h-4 w-48" />
              ) : quota.data ? (
                <>
                  <div className="flex items-center gap-2">
                    <span className="flex gap-1" aria-hidden>
                      {Array.from({ length: quota.data.limit }, (_, index) => (
                        <span
                          key={index}
                          className={`h-1.5 w-4 rounded-pill ${index < used ? 'bg-primary' : 'bg-surface-sunken'}`}
                        />
                      ))}
                    </span>
                    <span>
                      {fill(strings.publicPage.remainingOfLimitChecksLeftThisHour, {
                        remaining: quota.data.remaining,
                        limit: quota.data.limit,
                      })}
                    </span>
                  </div>
                  {quota.data.remaining < quota.data.limit && quota.data.reset_seconds > 0 ? (
                    <span>
                      {fill(strings.publicPage.renewsInResetseconds, {
                        resetseconds: formatReset(quota.data.reset_seconds),
                      })}
                    </span>
                  ) : null}
                </>
              ) : null}
            </div>
          ) : null}
        </section>

        {exhausted && !blocked ? (
          <div className="mx-auto mb-6 flex max-w-2xl items-center gap-2 text-sm text-warning">
            <Clock className="h-4 w-4" aria-hidden />{' '}
            {strings.publicPage.youHaveUsedThisHoursChecksComeBack}
          </div>
        ) : null}

        {submit.error ? (
          <div className="mx-auto mb-6 max-w-2xl">
            <ErrorBanner message={describe(submit.error)} />
          </div>
        ) : null}

        {result.error && !(result.error instanceof ApiError && result.error.status === 404) ? (
          <div className="mx-auto mb-6 max-w-2xl">
            <ErrorBanner
              message={strings.publicPage.theResultCouldNotBeRefreshed}
              onRetry={() => void result.refetch()}
            />
          </div>
        ) : null}

        {data ? (
          <Card
            className="mx-auto max-w-2xl"
            title={<span className="break-all font-mono text-base">{data.value}</span>}
            description={<ObservableTypeBadge type={data.type} />}
            actions={
              WAITING.has(data.status) ? (
                <Badge tone="info">{strings.publicPage.analysing}</Badge>
              ) : (
                <VerdictBadge verdict={asVerdict(data.verdict)} />
              )
            }
          >
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <StatusLine submission={data} />
              {!WAITING.has(data.status) ? (
                <Button variant="secondary" size="sm" onClick={startOver}>
                  {strings.publicPage.checkAnother}
                </Button>
              ) : null}
            </div>

            {data.sources.length === 0 ? null : (
              <ul className="divide-y divide-border">
                {data.sources.map((source) => {
                  const waiting = WAITING.has(source.status);
                  return (
                    <li
                      key={source.name}
                      className="flex items-center justify-between gap-3 py-2.5 text-sm"
                    >
                      <span className="flex items-center gap-2 font-medium">
                        {waiting ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-primary" aria-hidden />
                        ) : null}
                        {source.name}
                      </span>
                      <span className="flex items-center gap-2">
                        <span className="text-xs text-muted">
                          {SOURCE_LABEL[source.status] ?? source.status.toLowerCase()}
                        </span>
                        {waiting ? null : <VerdictBadge verdict={asVerdict(source.verdict)} />}
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>
        ) : null}

        {history.length > 0 ? (
          <section className="mx-auto mt-10 max-w-2xl" aria-labelledby="public-history">
            <div className="mb-2 flex items-center justify-between gap-3">
              <h2 id="public-history" className="text-sm font-medium text-muted">
                {strings.publicPage.yourRecentChecks}
              </h2>
              <Button variant="ghost" size="sm" onClick={clearHistory}>
                {strings.publicPage.clearHistory}
              </Button>
            </div>
            <ul className="divide-y divide-border rounded-lg border border-border bg-surface-raised">
              {history.map((entry) => (
                <li key={entry.id}>
                  <button
                    type="button"
                    onClick={() => reopen(entry.id)}
                    aria-current={entry.id === submissionId ? 'true' : undefined}
                    className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left text-sm hover:bg-surface-hover focus-visible:shadow-focus focus-visible:outline-none"
                  >
                    <span className="min-w-0 truncate font-mono" title={entry.value}>
                      {entry.value}
                    </span>
                    <span className="shrink-0 text-xs text-muted">{formatWhen(entry.at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        ) : null}

        {blocked ? null : (
          <PublicApiDoc limit={quota.data?.limit} windowSeconds={quota.data?.window_seconds} />
        )}
      </main>
    </div>
  );
}
