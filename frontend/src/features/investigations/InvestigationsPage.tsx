/** Investigations (experimental): the list, and a search across every graph. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Library, Lock, Network, Plus, Search, Trash2, Users, Workflow } from 'lucide-react';
import { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { useAuth } from '@/app/auth-context';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Field,
  Input,
  Select,
  Skeleton,
} from '@/components/ui';
import { TlpBadge } from '@/components/ui/TlpBadge';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { Tlp } from '@/lib/types';
import { investigationsApi, useInvestigationAvailability } from './api';

export function InvestigationsPage() {
  const availability = useInvestigationAvailability();
  if (availability.isLoading) return <Skeleton className="h-24" />;
  if (!availability.data?.enabled) return <Navigate to="/scan" replace />;
  return <InvestigationsList />;
}

function InvestigationsList() {
  const { can } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const canWrite = can('jobs:write');

  const list = useQuery({ queryKey: ['investigations', 'list'], queryFn: investigationsApi.list });

  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [tlp, setTlp] = useState<Tlp>('amber');
  const [term, setTerm] = useState('');
  const [submitted, setSubmitted] = useState('');

  const search = useQuery({
    queryKey: ['investigations', 'search', submitted],
    queryFn: () => investigationsApi.search(submitted),
    enabled: submitted.length >= 2,
  });

  const create = useMutation({
    mutationFn: investigationsApi.create,
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: ['investigations', 'list'] });
      navigate(`/investigations/${created.id}`);
    },
    onError: (error) =>
      toast.error(
        strings.investigationsPage.theInvestigationWasRefused,
        error instanceof ApiError ? error.message : '',
      ),
  });

  const remove = useMutation({
    mutationFn: investigationsApi.remove,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['investigations', 'list'] }),
    onError: (error) =>
      toast.error(
        strings.investigationsPage.theDeletionFailed,
        error instanceof ApiError ? error.message : '',
      ),
  });

  return (
    <div>
      <PageHeader
        breadcrumb={[strings.common.investigations]}
        title={strings.common.investigations}
        description={strings.investigationsPage.aCaseGraphAddAnAssetRightClickIt}
        actions={
          <>
            <Badge tone="warning">{strings.common.experimental}</Badge>
            <Link to="/investigations/library">
              <Button size="sm" icon={<Library className="h-4 w-4" aria-hidden />}>
                {strings.common.library}
              </Button>
            </Link>
            <Link to="/investigations/flows">
              <Button size="sm" icon={<Workflow className="h-4 w-4" aria-hidden />}>
                {strings.common.flows}
              </Button>
            </Link>
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="space-y-4">
          <Card
            title={strings.investigationsPage.searchEveryGraph}
            description={strings.investigationsPage.findWhereAValueAlreadyAppearsInAn}
          >
            <form
              className="flex gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                setSubmitted(term.trim());
              }}
            >
              <Input
                value={term}
                onChange={(event) => setTerm(event.target.value)}
                placeholder={strings.investigationsPage.exampleCom20301137AHash}
                aria-label={strings.investigationsPage.searchAValue}
              />
              <Button type="submit" icon={<Search className="h-4 w-4" aria-hidden />}>
                {strings.investigationsPage.search}
              </Button>
            </form>
            {search.data ? (
              search.data.length === 0 ? (
                <p className="mt-3 text-sm text-muted">
                  {strings.investigationsPage.noNodeMatches}
                </p>
              ) : (
                <ul className="mt-3 divide-y divide-border-subtle text-sm">
                  {search.data.map((hit) => (
                    <li key={hit.node_id} className="flex items-center justify-between gap-3 py-2">
                      <span className="min-w-0 [overflow-wrap:anywhere]">
                        <Badge className="mr-2">{hit.kind}</Badge>
                        <span className="font-mono text-xs">{hit.value}</span>
                      </span>
                      <Link
                        className="shrink-0 text-xs text-primary hover:underline"
                        to={`/investigations/${hit.investigation_id}?node=${hit.node_id}`}
                      >
                        {hit.investigation_title}
                      </Link>
                    </li>
                  ))}
                </ul>
              )
            ) : null}
          </Card>

          <Card title={strings.investigationsPage.yourInvestigations}>
            {list.isLoading ? <Skeleton className="h-16" /> : null}
            {list.error ? (
              <ErrorBanner
                message={
                  list.error instanceof ApiError
                    ? list.error.message
                    : strings.investigationsPage.theListFailedToLoad
                }
                onRetry={() => void list.refetch()}
              />
            ) : null}
            {list.data && list.data.length === 0 ? (
              <EmptyState
                title={strings.investigationsPage.noInvestigationYet}
                description={strings.investigationsPage.openOneOnTheRightThenAddTheFirst}
                icon={<Network className="h-5 w-5" aria-hidden />}
              />
            ) : null}
            {list.data && list.data.length > 0 ? (
              <ul className="divide-y divide-border-subtle">
                {list.data.map((item) => (
                  <li key={item.id} className="flex items-center justify-between gap-3 py-3">
                    <div className="min-w-0">
                      <Link
                        to={`/investigations/${item.id}`}
                        className="font-medium text-content [overflow-wrap:anywhere] hover:text-primary"
                      >
                        {item.title}
                      </Link>
                      <p className="mt-0.5 text-xs text-muted">
                        {fill(strings.investigationsPage.nodecountNodesEdgecountRelations, {
                          nodecount: item.node_count ?? 0,
                          edgecount: item.edge_count ?? 0,
                          graphcount:
                            (item.graph_count ?? 1) > 1
                              ? fill(strings.investigationsPage.graphcountGraphs, {
                                  graphcount: String(item.graph_count),
                                })
                              : '',
                          createdby: item.created_by,
                          updatedat: formatRelative(item.updated_at),
                        })}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge tone={item.shared_with > 0 ? 'info' : 'neutral'}>
                        {item.shared_with > 0 ? (
                          <Users className="mr-1 inline h-3 w-3" aria-hidden />
                        ) : (
                          <Lock className="mr-1 inline h-3 w-3" aria-hidden />
                        )}
                        {!item.is_owner
                          ? strings.investigationsPage.sharedWithYou
                          : item.shared_with > 0
                            ? strings.common.shared
                            : strings.common.private}
                      </Badge>
                      <TlpBadge tlp={item.tlp} />
                      {canWrite && item.is_owner ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-label={fill(strings.investigationsPage.deleteTitle, {
                            title: item.title,
                          })}
                          icon={<Trash2 className="h-4 w-4" aria-hidden />}
                          onClick={() => {
                            if (
                              window.confirm(
                                fill(strings.investigationsPage.deleteTitleAndItsGraphTheJobsStay, {
                                  title: item.title,
                                }),
                              )
                            )
                              remove.mutate(item.id);
                          }}
                        />
                      ) : null}
                    </div>
                  </li>
                ))}
              </ul>
            ) : null}
          </Card>
        </div>

        {canWrite ? (
          <Card title={strings.investigationsPage.newInvestigation}>
            <form
              onSubmit={(event) => {
                event.preventDefault();
                create.mutate({ title, description, tlp });
              }}
            >
              <Field label={strings.investigationsPage.title} htmlFor="inv-title" required>
                <Input
                  id="inv-title"
                  value={title}
                  onChange={(event) => setTitle(event.target.value)}
                  maxLength={160}
                  required
                />
              </Field>
              <Field label={strings.common.description} htmlFor="inv-desc">
                <Input
                  id="inv-desc"
                  value={description}
                  onChange={(event) => setDescription(event.target.value)}
                  maxLength={1024}
                />
              </Field>
              <Field
                label={strings.investigationsPage.tlp}
                htmlFor="inv-tlp"
                hint={strings.investigationsPage.everyScanOfThisGraphRunsAtThisLevel}
              >
                <Select
                  id="inv-tlp"
                  value={tlp}
                  onChange={(event) => setTlp(event.target.value as Tlp)}
                >
                  <option value="clear">{strings.investigationsPage.tlpClear}</option>
                  <option value="green">{strings.investigationsPage.tlpGreen}</option>
                  <option value="amber">{strings.investigationsPage.tlpAmber}</option>
                  <option value="red">{strings.investigationsPage.tlpRed}</option>
                </Select>
              </Field>
              <Button
                type="submit"
                variant="primary"
                loading={create.isPending}
                icon={<Plus className="h-4 w-4" aria-hidden />}
              >
                {strings.investigationsPage.open}
              </Button>
            </form>
          </Card>
        ) : null}
      </div>
    </div>
  );
}
