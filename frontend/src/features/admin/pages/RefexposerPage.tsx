/** Admin page for RefExposer: which referentials Xeno watches, and the verdict each one gives.
 *
 * The list of available referentials is what the RefExposer token may read. A watched
 * referential gives its own verdict when it holds the observable: an allow-list says
 * Clean, a blocklist says Malicious. Every change is saved at once.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, Trash2 } from 'lucide-react';
import { Link } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Select, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError, api } from '@/lib/api-client';
import type { RefexposerOverview, RefexposerVerdict } from '@/lib/types';

const KEY = ['admin', 'refexposer'];
const VERDICTS: RefexposerVerdict[] = ['unknown', 'clean', 'suspicious', 'malicious'];
const VERDICT_HELP: Record<RefexposerVerdict, string> = {
  unknown: 'Unknown (context only)',
  clean: 'Clean',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
};

interface Entry {
  id: string;
  name: string;
  verdict: RefexposerVerdict;
}

export function RefexposerPage() {
  const queryClient = useQueryClient();
  const toast = useToast();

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
        'The watch list could not be saved',
        error instanceof ApiError ? error.message : 'Unexpected failure.',
      ),
  });

  const data = query.data;
  const watched: Entry[] = (data?.watchlist ?? []).map(({ id, name, verdict }) => ({
    id,
    name,
    verdict,
  }));
  const watchedIds = new Set(watched.map((entry) => entry.id.toLowerCase()));
  const candidates = (data?.available ?? []).filter(
    (entry) => !watchedIds.has(entry.id.toLowerCase()),
  );

  const setVerdict = (id: string, verdict: RefexposerVerdict) =>
    save.mutate(watched.map((entry) => (entry.id === id ? { ...entry, verdict } : entry)));
  const unwatch = (id: string) => save.mutate(watched.filter((entry) => entry.id !== id));
  const watch = (entry: Entry) => save.mutate([...watched, entry]);

  return (
    <div className="mx-auto max-w-4xl">
      <PageHeader
        breadcrumb={['Home', 'Admin', 'RefExposer']}
        title="RefExposer"
        description="Choose the referentials Xeno looks at and the verdict a match in each one gives. When several match, the most severe verdict wins."
      />

      {query.isLoading ? (
        <Skeleton className="h-40" />
      ) : query.error || !data ? (
        <ErrorBanner
          message={
            query.error instanceof ApiError
              ? query.error.message
              : 'RefExposer could not be loaded.'
          }
          onRetry={() => void query.refetch()}
        />
      ) : (
        <>
          {!data.enabled ? (
            <p className="mb-4 text-sm text-warning">
              The RefExposer analyzer is disabled. Set its address and token, then enable it in{' '}
              <Link to="/admin/plugins" className="underline">
                Plugins &amp; keys
              </Link>
              ; the watch list only applies once it is on.
            </p>
          ) : null}
          {data.error ? (
            <div className="mb-4">
              <ErrorBanner
                message={`The referentials could not be listed: ${data.error}`}
                onRetry={() => void query.refetch()}
              />
            </div>
          ) : null}

          <Card
            title="Watched referentials"
            description={
              watched.length === 0
                ? 'Nothing watched: the analyzer searches every referential the token can read, and a match stays Unknown unless you set the default verdict in its options.'
                : 'Only these referentials are searched.'
            }
            className="mb-4"
          >
            {watched.length === 0 ? (
              <p className="text-sm text-muted">Add a referential from the list below.</p>
            ) : (
              <ul className="divide-y divide-border">
                {watched.map((entry, index) => {
                  const known = data.watchlist[index]?.available;
                  return (
                    <li
                      key={entry.id}
                      className="flex flex-wrap items-center justify-between gap-3 py-3"
                    >
                      <div className="min-w-0">
                        <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                          {entry.name}
                          {known === false ? (
                            <Badge tone="warning">Not readable with this token</Badge>
                          ) : null}
                        </p>
                        <p className="text-xs text-muted">{entry.id}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Select
                          aria-label={`Verdict for a match in ${entry.name}`}
                          className="h-8 w-48 text-xs"
                          value={entry.verdict}
                          disabled={save.isPending}
                          onChange={(event) =>
                            setVerdict(entry.id, event.target.value as RefexposerVerdict)
                          }
                        >
                          {VERDICTS.map((verdict) => (
                            <option key={verdict} value={verdict}>
                              {VERDICT_HELP[verdict]}
                            </option>
                          ))}
                        </Select>
                        <Button
                          aria-label={`Stop watching ${entry.name}`}
                          icon={<Trash2 className="h-4 w-4" aria-hidden />}
                          disabled={save.isPending}
                          onClick={() => unwatch(entry.id)}
                        />
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>

          <Card
            title="Available referentials"
            description={
              data.base_url
                ? `Readable with the token of ${data.base_url}.`
                : 'Set the base URL of your RefExposer instance in the analyzer options.'
            }
          >
            {candidates.length === 0 ? (
              <p className="text-sm text-muted">
                {data.error
                  ? 'The list is unavailable.'
                  : 'Every available referential is already watched.'}
              </p>
            ) : (
              <ul className="divide-y divide-border">
                {candidates.map((entry) => (
                  <li
                    key={entry.id}
                    className="flex flex-wrap items-center justify-between gap-3 py-3"
                  >
                    <div className="min-w-0">
                      <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                        {entry.name}
                        {entry.category ? <Badge>{entry.category}</Badge> : null}
                      </p>
                      <p className="text-xs text-muted">
                        {entry.id}
                        {entry.rows !== null ? ` · ${entry.rows.toLocaleString()} rows` : ''}
                        {entry.description ? ` · ${entry.description}` : ''}
                      </p>
                    </div>
                    <Button
                      icon={<Plus className="h-4 w-4" aria-hidden />}
                      disabled={save.isPending}
                      onClick={() =>
                        watch({ id: entry.id, name: entry.name, verdict: 'unknown' })
                      }
                    >
                      Watch
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </>
      )}
    </div>
  );
}
