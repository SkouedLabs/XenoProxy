/** Admin page for RefExposer: which referentials Xeno watches, and the verdict each one gives.
 *
 * The list of available referentials is what the RefExposer token may read. A watched
 * referential gives its own verdict when it holds the observable: an allow-list says
 * Clean, a blocklist says Malicious. Every change is saved at once.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Database, Eye, EyeOff, Plus, Search, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, ErrorBanner, Input, Skeleton } from '@/components/ui';
import { VERDICT_FILL, VERDICT_RAIL } from '@/components/ui/verdict';
import { useToast } from '@/components/ui/Toast';
import { fill, rich, strings } from '@/lib/i18n';
import { ApiError, api } from '@/lib/api-client';
import type { RefexposerColumn, RefexposerOverview, RefexposerVerdict } from '@/lib/types';

const KEY = ['admin', 'refexposer'];
const VERDICTS: RefexposerVerdict[] = ['unknown', 'clean', 'suspicious', 'malicious'];
const VERDICT_LABEL: Record<RefexposerVerdict, string> = strings.verdict;
const VERDICT_HINT: Record<RefexposerVerdict, string> = {
  unknown: strings.refexposerPage.aMatchIsContextOnly,
  clean: strings.refexposerPage.aMatchMeansCleanAllowList,
  suspicious: strings.refexposerPage.aMatchMeansSuspicious,
  malicious: strings.refexposerPage.aMatchMeansMaliciousBlocklist,
};

interface Entry {
  id: string;
  name: string;
  verdict: RefexposerVerdict;
  whitelist: boolean;
  tag: string;
  tag_columns: string[];
}

const MAX_TAG_COLUMNS = 5;

/** The fixed tag a match adds. Saved when the field loses focus, not on every keystroke. */
function FixedTagInput({
  entry,
  disabled,
  onSave,
}: {
  entry: Entry;
  disabled: boolean;
  onSave: (tag: string) => void;
}) {
  const [draft, setDraft] = useState(entry.tag);
  const commit = () => {
    const clean = draft.trim();
    if (clean !== entry.tag) onSave(clean);
  };
  return (
    <label className="mt-3 block text-xs font-medium text-muted">
      {rich(strings.refexposerPage.tagOnMatchSpan, {
        span: (
          <span className="font-normal text-faint">
            {strings.refexposerPage.addedToTheJobAndToTheRefexposerNode}
          </span>
        ),
      })}

      <Input
        value={draft}
        maxLength={80}
        disabled={disabled}
        placeholder={strings.refexposerPage.eGCustomerAsset}
        onChange={(event) => setDraft(event.target.value)}
        onBlur={commit}
        onKeyDown={(event) => {
          if (event.key === 'Enter') commit();
        }}
        className="mt-1.5"
      />
    </label>
  );
}

function TagColumnPicker({
  entry,
  disabled,
  onChange,
}: {
  entry: Entry;
  disabled: boolean;
  onChange: (columns: string[]) => void;
}) {
  const columns = useQuery({
    queryKey: [...KEY, 'columns', entry.id],
    queryFn: () =>
      api.get<{ id: string; columns: RefexposerColumn[] }>(
        `/admin/refexposer/referentials/${encodeURIComponent(entry.id)}/columns`,
      ),
    staleTime: 60_000,
    retry: false,
  });
  const chosen = new Set(entry.tag_columns);
  const toggle = (name: string) =>
    onChange(
      chosen.has(name) ? entry.tag_columns.filter((c) => c !== name) : [...entry.tag_columns, name],
    );

  return (
    <div className="mt-3">
      <p className="mb-1.5 text-xs font-medium text-muted">
        {rich(strings.refexposerPage.tagColumnsSpan, {
          span: (
            <span className="font-normal text-faint">
              {strings.refexposerPage.aValueBecomesTheTagColumnValueAYesNo}
            </span>
          ),
        })}
      </p>
      {columns.isLoading ? (
        <Skeleton className="h-6" />
      ) : columns.error || !columns.data ? (
        <p className="text-xs text-muted">
          {fill(strings.refexposerPage.tagcolumnsTheColumnsCouldNotBeListed, {
            tagcolumns:
              chosen.size > 0
                ? fill(strings.refexposerPage.taggingWithTagcolumns, {
                    tagcolumns: entry.tag_columns.join(', '),
                  })
                : '',
          })}
        </p>
      ) : (
        <div
          role="group"
          aria-label={fill(strings.refexposerPage.tagColumnsOfName, { name: entry.name })}
          className="flex flex-wrap gap-1.5"
        >
          {columns.data.columns.map((column) => {
            const active = chosen.has(column.name);
            return (
              <button
                key={column.name}
                type="button"
                title={column.type || undefined}
                aria-pressed={active}
                disabled={disabled || (!active && chosen.size >= MAX_TAG_COLUMNS)}
                onClick={() => toggle(column.name)}
                className={`rounded-pill border px-2.5 py-1 font-mono text-xs transition-colors disabled:opacity-50 ${
                  active
                    ? 'border-transparent bg-surface-sunken text-text shadow-sm ring-1 ring-border-strong'
                    : 'border-border text-muted hover:bg-surface-hover hover:text-text'
                }`}
              >
                {column.name}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

function StatTile({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface-raised px-4 py-3">
      <p className="text-xs font-medium uppercase tracking-wide text-faint">{label}</p>
      <p className="mt-1 text-lg font-semibold">{value}</p>
      {hint ? (
        <p className="mt-0.5 truncate text-xs text-muted" title={hint}>
          {hint}
        </p>
      ) : null}
    </div>
  );
}

function VerdictPicker({
  name,
  value,
  disabled,
  onChange,
}: {
  name: string;
  value: RefexposerVerdict;
  disabled: boolean;
  onChange: (verdict: RefexposerVerdict) => void;
}) {
  return (
    <div
      role="group"
      aria-label={fill(strings.refexposerPage.verdictForAMatchInName, { name })}
      className="flex flex-wrap gap-1.5"
    >
      {VERDICTS.map((verdict) => {
        const active = verdict === value;
        return (
          <button
            key={verdict}
            type="button"
            title={VERDICT_HINT[verdict]}
            aria-pressed={active}
            disabled={disabled}
            onClick={() => onChange(verdict)}
            className={`inline-flex items-center gap-1.5 rounded-pill border px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-60 ${
              active
                ? 'border-transparent bg-surface-sunken text-text shadow-sm ring-1 ring-border-strong'
                : 'border-border text-muted hover:bg-surface-hover hover:text-text'
            }`}
          >
            <span className={`h-2 w-2 rounded-full ${VERDICT_FILL[verdict]}`} aria-hidden />
            {VERDICT_LABEL[verdict]}
          </button>
        );
      })}
    </div>
  );
}

export function RefexposerPage() {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [search, setSearch] = useState('');

  const query = useQuery({
    queryKey: KEY,
    queryFn: () => api.get<RefexposerOverview>('/admin/refexposer'),
  });

  const save = useMutation({
    mutationFn: (items: Entry[]) =>
      api.put<RefexposerOverview>('/admin/refexposer/watchlist', { items }),
    onSuccess: (data) => queryClient.setQueryData(KEY, data),
    onError: (error) =>
      toast.error(
        strings.refexposerPage.theWatchListCouldNotBeSaved,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      ),
  });

  const data = query.data;
  const watched: Entry[] = useMemo(
    () =>
      (data?.watchlist ?? []).map(({ id, name, verdict, whitelist, tag, tag_columns }) => ({
        id,
        name,
        verdict,
        whitelist: Boolean(whitelist),
        tag: tag ?? '',
        tag_columns: tag_columns ?? [],
      })),
    [data],
  );
  const watchedIds = useMemo(
    () => new Set(watched.map((entry) => entry.id.toLowerCase())),
    [watched],
  );
  const candidates = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (data?.available ?? []).filter(
      (entry) =>
        !watchedIds.has(entry.id.toLowerCase()) &&
        (needle === '' ||
          entry.name.toLowerCase().includes(needle) ||
          entry.id.toLowerCase().includes(needle) ||
          (entry.category ?? '').toLowerCase().includes(needle)),
    );
  }, [data, watchedIds, search]);

  const setVerdict = (id: string, verdict: RefexposerVerdict) =>
    save.mutate(
      watched.map((entry) =>
        entry.id === id
          ? { ...entry, verdict, whitelist: verdict === 'clean' && entry.whitelist }
          : entry,
      ),
    );
  const setWhitelist = (id: string, whitelist: boolean) =>
    save.mutate(watched.map((entry) => (entry.id === id ? { ...entry, whitelist } : entry)));
  const setTag = (id: string, tag: string) =>
    save.mutate(watched.map((entry) => (entry.id === id ? { ...entry, tag } : entry)));
  const setTagColumns = (id: string, tag_columns: string[]) =>
    save.mutate(watched.map((entry) => (entry.id === id ? { ...entry, tag_columns } : entry)));
  const unwatch = (id: string) => save.mutate(watched.filter((entry) => entry.id !== id));
  const watch = (entry: Entry) => save.mutate([...watched, entry]);

  if (query.isLoading) {
    return (
      <div className="mx-auto max-w-5xl">
        <PageHeader
          breadcrumb={[
            strings.common.home,
            strings.common.admin,
            strings.refexposerPage.refexposer,
          ]}
          title={strings.refexposerPage.refexposer}
        />
        <Skeleton className="h-40" />
      </div>
    );
  }

  if (query.error || !data) {
    return (
      <div className="mx-auto max-w-5xl">
        <PageHeader
          breadcrumb={[
            strings.common.home,
            strings.common.admin,
            strings.refexposerPage.refexposer,
          ]}
          title={strings.refexposerPage.refexposer}
        />
        <ErrorBanner
          message={
            query.error instanceof ApiError
              ? query.error.message
              : strings.refexposerPage.refexposerCouldNotBeLoaded
          }
          onRetry={() => void query.refetch()}
        />
      </div>
    );
  }

  const unreadable = data.watchlist.filter((entry) => entry.available === false).length;

  return (
    <div className="mx-auto max-w-5xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.refexposerPage.refexposer]}
        title={strings.refexposerPage.refexposer}
        description={strings.refexposerPage.chooseTheReferentialsXenoLooksAtAnd}
      />

      {!data.enabled ? (
        <div className="mb-4 flex items-start gap-2 rounded-lg border border-warning-border bg-warning-soft px-4 py-3 text-sm text-warning">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <p>
            {rich(strings.refexposerPage.theAnalyzerIsDisabledSoTheWatchList, {
              link: (
                <Link to="/admin/plugins" className="underline">
                  {strings.common.pluginsKeys}
                </Link>
              ),
            })}
          </p>
        </div>
      ) : null}

      {data.error ? (
        <div className="mb-4">
          <ErrorBanner
            message={fill(strings.refexposerPage.theReferentialsCouldNotBeListedError, {
              error: data.error,
            })}
            onRetry={() => void query.refetch()}
          />
        </div>
      ) : null}

      <div className="mb-6 grid gap-3 sm:grid-cols-3">
        <StatTile
          label={strings.common.analyzer}
          value={data.enabled ? 'Enabled' : 'Disabled'}
          hint={data.base_url || strings.refexposerPage.noAddressSet}
        />
        <StatTile
          label={strings.refexposerPage.watched}
          value={`${watched.length} referential${watched.length === 1 ? '' : 's'}`}
          hint={
            unreadable > 0
              ? fill(strings.refexposerPage.unreadableNotReadableWithThisToken, { unreadable })
              : watched.length === 0
                ? strings.refexposerPage.everyReadableReferentialIsSearched
                : strings.refexposerPage.onlyTheseAreSearched
          }
        />
        <StatTile
          label={strings.refexposerPage.available}
          value={`${data.available.length} readable`}
          hint={data.base_url ? strings.refexposerPage.withTheConfiguredToken : undefined}
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
        <section aria-labelledby="refexposer-watched">
          <div className="mb-3 flex items-center justify-between">
            <h2 id="refexposer-watched" className="text-sm font-semibold">
              {strings.refexposerPage.watchedReferentials}
            </h2>
            <Badge>{watched.length}</Badge>
          </div>

          {watched.length === 0 ? (
            <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-border-strong px-6 py-10 text-center">
              <Eye className="h-6 w-6 text-faint" aria-hidden />
              <p className="text-sm font-medium">{strings.refexposerPage.nothingWatchedYet}</p>
              <p className="max-w-sm text-xs text-muted">
                {strings.refexposerPage.withoutAWatchListTheAnalyzerSearches}
              </p>
            </div>
          ) : (
            <ul className="space-y-3">
              {watched.map((entry, index) => {
                const readable = data.watchlist[index]?.available;
                return (
                  <li key={entry.id} className="card relative overflow-hidden py-3 pl-5 pr-4">
                    <span
                      className={`absolute inset-y-0 left-0 w-1 ${VERDICT_RAIL[entry.verdict]}`}
                      aria-hidden
                    />
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                          <span className="break-words">{entry.name || entry.id}</span>
                          {readable === false ? (
                            <Badge tone="warning">
                              {strings.refexposerPage.notReadableWithThisToken}
                            </Badge>
                          ) : null}
                        </p>
                        <p className="mt-0.5 break-all font-mono text-xs text-muted">{entry.id}</p>
                      </div>
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={fill(strings.refexposerPage.stopWatchingName, {
                          name: entry.name,
                        })}
                        title={strings.refexposerPage.stopWatching}
                        icon={<Trash2 className="h-4 w-4" aria-hidden />}
                        disabled={save.isPending}
                        onClick={() => unwatch(entry.id)}
                      />
                    </div>
                    <div className="mt-3">
                      <VerdictPicker
                        name={entry.name || entry.id}
                        value={entry.verdict}
                        disabled={save.isPending}
                        onChange={(verdict) => setVerdict(entry.id, verdict)}
                      />
                    </div>
                    {entry.verdict === 'clean' ? (
                      <label className="mt-3 flex items-start gap-2 text-xs text-muted">
                        <input
                          type="checkbox"
                          className="mt-0.5"
                          checked={entry.whitelist}
                          disabled={save.isPending}
                          onChange={(event) => setWhitelist(entry.id, event.target.checked)}
                        />
                        <span>{strings.refexposerPage.overrideAMatchLiftsAMaliciousVerdict}</span>
                      </label>
                    ) : null}
                    <FixedTagInput
                      key={`${entry.id}:${entry.tag}`}
                      entry={entry}
                      disabled={save.isPending}
                      onSave={(tag) => setTag(entry.id, tag)}
                    />
                    {readable === false ? null : (
                      <TagColumnPicker
                        entry={entry}
                        disabled={save.isPending}
                        onChange={(columns) => setTagColumns(entry.id, columns)}
                      />
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section aria-labelledby="refexposer-available">
          <div className="mb-3 flex items-center justify-between">
            <h2 id="refexposer-available" className="text-sm font-semibold">
              {strings.refexposerPage.availableReferentials}
            </h2>
            <Badge>{candidates.length}</Badge>
          </div>

          {data.error ? (
            <p className="rounded-lg border border-border px-4 py-6 text-center text-sm text-muted">
              {strings.refexposerPage.theListIsUnavailableUntilRefexposer}
            </p>
          ) : data.available.length === 0 ? (
            <p className="rounded-lg border border-border px-4 py-6 text-center text-sm text-muted">
              {strings.refexposerPage.theTokenCanReadNoReferentialYet}
            </p>
          ) : (
            <>
              <div className="relative mb-3">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint"
                  aria-hidden
                />
                <Input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder={strings.refexposerPage.filterByNameIdOrCategory}
                  aria-label={strings.refexposerPage.filterAvailableReferentials}
                  className="pl-9"
                />
              </div>

              {candidates.length === 0 ? (
                <p className="rounded-lg border border-border px-4 py-6 text-center text-sm text-muted">
                  {search
                    ? strings.refexposerPage.noReferentialMatchesThisFilter
                    : strings.refexposerPage.everyAvailableReferentialIsWatched}
                </p>
              ) : (
                <ul className="space-y-2">
                  {candidates.map((entry) => (
                    <li
                      key={entry.id}
                      className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface-raised px-3.5 py-2.5"
                    >
                      <div className="min-w-0">
                        <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                          <Database className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
                          <span className="break-words">{entry.name || entry.id}</span>
                        </p>
                        <p className="mt-0.5 break-all text-xs text-muted">
                          {entry.category ? `${entry.category} · ` : ''}
                          {entry.rows !== null
                            ? fill(strings.refexposerPage.rowsRows, {
                                rows: entry.rows.toLocaleString('en-US'),
                              })
                            : strings.refexposerPage.rowsUnknown}
                        </p>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        icon={<Plus className="h-3.5 w-3.5" aria-hidden />}
                        disabled={save.isPending}
                        onClick={() =>
                          watch({
                            id: entry.id,
                            name: entry.name,
                            verdict: 'unknown',
                            whitelist: false,
                            tag: '',
                            tag_columns: [],
                          })
                        }
                      >
                        {strings.refexposerPage.watch}
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}

          {watched.length > 0 ? (
            <p className="mt-4 flex items-center gap-1.5 text-xs text-muted">
              <EyeOff className="h-3 w-3" aria-hidden />
              {strings.refexposerPage.changesAreSavedAsSoonAsYouMakeThem}
            </p>
          ) : null}
        </section>
      </div>
    </div>
  );
}
