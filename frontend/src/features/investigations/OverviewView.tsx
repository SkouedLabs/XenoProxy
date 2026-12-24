/** The case at a glance: figures over all its graphs, tasks, central nodes, latest activity. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { Button, Card, ErrorBanner, Input, Skeleton, Stat } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { cn } from '@/lib/cn';
import { formatRelative } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import { investigationsApi, messageOf, type CaseTask } from './api';
import { colourOf, flagColour } from './kinds';

export function OverviewView({
  investigationId,
  canWrite,
  onOpen,
}: {
  investigationId: string;
  canWrite: boolean;
  /** Open a node, which may be in another graph of the case. */
  onOpen: (graphId: string, nodeId: string) => void;
}) {
  const overview = useQuery({
    queryKey: ['investigations', 'overview', investigationId],
    queryFn: () => investigationsApi.overview(investigationId),
    staleTime: 0,
  });
  const data = overview.data;
  if (overview.error && !data) {
    return (
      <ErrorBanner message={messageOf(overview.error)} onRetry={() => void overview.refetch()} />
    );
  }
  if (!data) return <Skeleton className="h-96" />;

  const scans = Object.values(data.scans).reduce((sum, count) => sum + count, 0);
  const failed = data.scans.FAILED ?? 0;
  const most = data.kinds[0]?.count ?? 1;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat
          label={strings.overviewView.nodes}
          value={data.nodes}
          hint={fill(
            data.graphs > 1
              ? strings.overviewView.inGraphsGraphs
              : strings.overviewView.inGraphsGraph,
            { graphs: data.graphs },
          )}
        />
        <Stat label={strings.common.relations} value={data.relations} />
        <Stat
          label={strings.common.scans}
          value={scans}
          hint={failed > 0 ? fill(strings.overviewView.failedFailed, { failed }) : undefined}
        />
        <Stat label={strings.common.analyses} value={data.notes} />
      </div>
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Tasks investigationId={investigationId} tasks={data.tasks} canWrite={canWrite} />
        <Card
          title={strings.overviewView.mostConnectedNodes}
          description={strings.overviewView.whereTheCaseHoldsTogether}
        >
          {data.central.length === 0 ? (
            <p className="text-sm text-muted">{strings.overviewView.noRelationYet}</p>
          ) : null}
          <ul className="space-y-1 text-sm">
            {data.central.map((node) => (
              <li key={node.id}>
                <button
                  type="button"
                  onClick={() => onOpen(node.graph_id, node.id)}
                  className="flex w-full items-center gap-2 rounded-md px-2 py-1 text-left hover:bg-surface-hover"
                >
                  <Dot colour={colourOf(node.kind)} />
                  <span className="min-w-0 flex-1 truncate" title={node.value}>
                    {node.value}
                  </span>
                  <span className="shrink-0 text-xs text-faint">
                    {node.kind} · {node.links}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        <Card title={strings.overviewView.kindsOfNodes}>
          {data.kinds.length === 0 ? (
            <p className="text-sm text-muted">{strings.overviewView.emptyCase}</p>
          ) : null}
          <ul className="space-y-1.5 text-sm">
            {data.kinds.map(({ kind, count }) => (
              <li key={kind} className="grid grid-cols-[8rem_1fr_2.5rem] items-center gap-2">
                <span className="truncate" title={kind}>
                  {kind}
                </span>
                <span className="h-2 rounded-pill bg-surface-sunken" aria-hidden>
                  <span
                    className="block h-2 rounded-pill bg-primary"
                    style={{ width: `${Math.max(2, (100 * count) / most)}%` }}
                  />
                </span>
                <span className="text-right text-xs tabular text-muted">{count}</span>
              </li>
            ))}
          </ul>
          {data.flags.length > 0 ? (
            <p className="mt-4 flex flex-wrap gap-3 text-xs text-muted">
              {data.flags.map(({ flag, count }) => (
                <span key={flag} className="inline-flex items-center gap-1.5">
                  <Dot colour={flagColour(flag) ?? 'var(--color-content-muted)'} />{' '}
                  {fill(strings.overviewView.countFlaggedFlag, { count, flag })}
                </span>
              ))}
            </p>
          ) : null}
        </Card>
        <Card title={strings.overviewView.latestActivity}>
          {data.activity.length === 0 ? (
            <p className="text-sm text-muted">{strings.overviewView.nothingYet}</p>
          ) : null}
          <ol className="max-h-96 space-y-2 overflow-y-auto text-sm">
            {data.activity.map((entry, index) => (
              <li key={index} className="flex items-baseline justify-between gap-3">
                <span className="min-w-0 [overflow-wrap:anywhere]">
                  {entry.text}
                  {entry.detail ? (
                    <span className="text-xs text-muted"> · {entry.detail}</span>
                  ) : null}
                </span>
                <span className="shrink-0 text-xs text-faint">
                  {entry.by} · {formatRelative(entry.at)}
                </span>
              </li>
            ))}
          </ol>
        </Card>
      </div>
    </div>
  );
}

function Dot({ colour }: { colour: string }) {
  return <span className="h-2 w-2 shrink-0 rounded-pill" style={{ background: colour }} />;
}

function Tasks({
  investigationId,
  tasks,
  canWrite,
}: {
  investigationId: string;
  tasks: CaseTask[];
  canWrite: boolean;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [title, setTitle] = useState('');
  const change = useMutation({
    mutationFn: (run: () => Promise<unknown>) => run(),
    onSuccess: () =>
      queryClient.invalidateQueries({ queryKey: ['investigations', 'overview', investigationId] }),
    onError: (error) => toast.error(strings.overviewView.theTaskWasNotSaved, messageOf(error)),
  });
  const left = tasks.filter((task) => !task.done).length;
  return (
    <Card
      title={strings.overviewView.tasks}
      description={
        tasks.length > 0
          ? fill(strings.overviewView.leftLeftOfCount, { left, count: tasks.length })
          : strings.overviewView.whatIsLeftToCheck
      }
    >
      <ul className="space-y-1">
        {tasks.map((task) => (
          <li key={task.id} className="flex items-center gap-2 text-sm">
            <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 py-1">
              <input
                type="checkbox"
                className="h-4 w-4 shrink-0 accent-primary"
                checked={task.done}
                disabled={!canWrite || change.isPending}
                onChange={() =>
                  change.mutate(() =>
                    investigationsApi.patchTask(investigationId, task.id, { done: !task.done }),
                  )
                }
              />
              <span
                className={cn('[overflow-wrap:anywhere]', task.done && 'text-faint line-through')}
              >
                {task.title}
              </span>
            </label>
            {task.done && task.done_by ? (
              <span className="text-xs text-faint">{task.done_by}</span>
            ) : null}
            {canWrite ? (
              <Button
                size="sm"
                variant="ghost"
                className="w-8 px-0"
                aria-label={fill(strings.overviewView.deleteTheTaskTitle, { title: task.title })}
                onClick={() =>
                  change.mutate(() => investigationsApi.removeTask(investigationId, task.id))
                }
              >
                <Trash2 className="h-4 w-4" aria-hidden />
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
      {canWrite ? (
        <form
          className="mt-3 flex gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const text = title.trim();
            if (!text) return;
            change.mutate(() => investigationsApi.addTask(investigationId, text), {
              onSuccess: () => setTitle(''),
            });
          }}
        >
          <Input
            className="h-8 text-xs"
            aria-label={strings.overviewView.newTask}
            placeholder={strings.overviewView.checkWhoOwnsTheSecondDomain}
            value={title}
            maxLength={240}
            onChange={(event) => setTitle(event.target.value)}
          />
          <Button
            type="submit"
            size="sm"
            loading={change.isPending}
            icon={<Plus className="h-4 w-4" aria-hidden />}
          >
            {strings.common.add}
          </Button>
        </form>
      ) : null}
    </Card>
  );
}
