/** Flows: a saved tree of scans, run on a node from the graph's right-click menu. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, CornerDownRight, Plus, Trash2, Workflow } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, Navigate } from 'react-router-dom';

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
import { useToast } from '@/components/ui/Toast';
import { cn } from '@/lib/cn';
import { fill, strings } from '@/lib/i18n';
import {
  investigationsApi,
  messageOf,
  useInvestigationAvailability,
  type Flow,
  type FlowBody,
  type FlowScanner,
  type FlowStep,
} from './api';
import { INTERACTION_TONE, KINDS } from './kinds';

const MAX_STEPS = 20;

export function FlowsPage() {
  const availability = useInvestigationAvailability();
  if (availability.isLoading) return <Skeleton className="h-24" />;
  if (!availability.data?.enabled) return <Navigate to="/scan" replace />;
  return <Flows />;
}

function Flows() {
  const { can } = useAuth();
  const canWrite = can('jobs:write');
  const toast = useToast();
  const queryClient = useQueryClient();
  const flows = useQuery({
    queryKey: ['investigations', 'flows'],
    queryFn: investigationsApi.flows,
  });
  const scanners = useQuery({
    queryKey: ['investigations', 'flow-scanners'],
    queryFn: investigationsApi.flowScanners,
    staleTime: 60_000,
  });
  const [open, setOpen] = useState<string | null>(null);
  /** What a new flow starts from when it is a copy. */
  const [draft, setDraft] = useState<FlowBody | undefined>();
  const current =
    open === 'new' ? undefined : (flows.data?.find((flow) => flow.id === open) ?? flows.data?.[0]);

  const reload = () => queryClient.invalidateQueries({ queryKey: ['investigations', 'flows'] });
  const save = useMutation({
    mutationFn: (input: { id: string | null; body: FlowBody }) =>
      investigationsApi.saveFlow(input.id, input.body),
    onSuccess: async (flow) => {
      await reload();
      setOpen(flow.id);
      toast.success(strings.flowsPage.flowSaved);
    },
    onError: (error) => toast.error(strings.flowsPage.theFlowWasRefused, messageOf(error)),
  });
  const remove = useMutation({
    mutationFn: investigationsApi.removeFlow,
    onSuccess: () => {
      setOpen(null);
      void reload();
    },
    onError: (error) => toast.error(strings.flowsPage.theFlowWasNotDeleted, messageOf(error)),
  });

  const error = flows.error ?? scanners.error;
  return (
    <div>
      <PageHeader
        breadcrumb={[strings.common.investigations, strings.common.flows]}
        title={strings.common.flows}
        description={strings.flowsPage.aChainOfScansEachStepRunsOnWhatThe}
        actions={
          <>
            <Link to="/investigations/library">
              <Button size="sm">{strings.common.library}</Button>
            </Link>
            <Link to="/investigations">
              <Button variant="ghost" size="sm">
                {strings.common.allInvestigations}
              </Button>
            </Link>
          </>
        }
      />
      {error ? <ErrorBanner message={messageOf(error)} /> : null}
      <div className="grid gap-4 lg:grid-cols-[17rem_minmax(0,1fr)]">
        <Card
          title={strings.flowsPage.savedFlows}
          actions={
            canWrite ? (
              <Button
                size="sm"
                icon={<Plus className="h-4 w-4" aria-hidden />}
                onClick={() => {
                  setDraft(undefined);
                  setOpen('new');
                }}
              >
                {strings.common.new}
              </Button>
            ) : undefined
          }
        >
          {flows.isLoading ? <Skeleton className="h-16" /> : null}
          {flows.data?.length === 0 ? (
            <p className="text-sm text-muted">{strings.common.noneYet}</p>
          ) : null}
          <ul className="space-y-1">
            {flows.data?.map((flow) => (
              <li key={flow.id}>
                <button
                  type="button"
                  onClick={() => setOpen(flow.id)}
                  className={cn(
                    'w-full rounded-md px-2 py-1.5 text-left text-sm hover:bg-surface-hover',
                    current?.id === flow.id && 'bg-primary-soft',
                  )}
                >
                  <span className="block truncate" title={flow.name}>
                    {flow.name}
                  </span>
                  <span className="flex items-center justify-between gap-2 text-xs text-faint">
                    {fill(strings.flowsPage.fromInputkindCountSteps, {
                      inputkind: flow.input_kind,
                      count: flow.steps.length,
                    })}
                    {flow.built_in ? <Badge>{strings.flowsPage.builtIn}</Badge> : null}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        {scanners.data && (current || open === 'new') ? (
          <FlowEditor
            key={current?.id ?? `new-${draft?.name ?? ''}`}
            flow={current}
            draft={draft}
            scanners={scanners.data}
            canWrite={canWrite && !current?.built_in}
            saving={save.isPending}
            onSave={(body) => save.mutate({ id: current?.id ?? null, body })}
            onCopy={
              canWrite && current
                ? () => {
                    setDraft({
                      name: fill(strings.flowsPage.nameCopy, { name: current.name }).slice(0, 120),
                      description: current.description,
                      input_kind: current.input_kind,
                      steps: current.steps,
                    });
                    setOpen('new');
                  }
                : undefined
            }
            onDelete={(id) => {
              if (window.confirm(strings.flowsPage.deleteThisFlowTheGraphsItFilledStay))
                remove.mutate(id);
            }}
          />
        ) : flows.isLoading || scanners.isLoading ? (
          <Skeleton className="h-64" />
        ) : (
          <EmptyState
            title={strings.flowsPage.noFlowYet}
            description={strings.flowsPage.createOneToChainSeveralScansInOne}
            icon={<Workflow className="h-5 w-5" aria-hidden />}
          />
        )}
      </div>
    </div>
  );
}

function FlowEditor({
  flow,
  draft,
  scanners,
  canWrite,
  saving,
  onSave,
  onCopy,
  onDelete,
}: {
  flow: Flow | undefined;
  draft: FlowBody | undefined;
  scanners: FlowScanner[];
  canWrite: boolean;
  saving: boolean;
  onSave: (body: FlowBody) => void;
  onCopy: (() => void) | undefined;
  onDelete: (id: string) => void;
}) {
  const start = flow ?? draft;
  const [name, setName] = useState(start?.name ?? '');
  const [description, setDescription] = useState(start?.description ?? '');
  const [inputKind, setInputKind] = useState(start?.input_kind ?? 'domain');
  const [steps, setSteps] = useState<FlowStep[]>(start?.steps ?? []);
  const byName = useMemo(() => new Map(scanners.map((item) => [item.name, item])), [scanners]);
  const inputs = useMemo(
    () =>
      [
        ...new Set([
          ...scanners.flatMap((item) => item.kinds),
          ...(start ? [start.input_kind] : []),
        ]),
      ].sort(),
    [scanners, start],
  );

  function add(parent: string | null, scanner: string) {
    if (!scanner) return;
    const used = new Set(steps.map((step) => step.id));
    let number = steps.length + 1;
    while (used.has(`s${number}`)) number += 1;
    setSteps([...steps, { id: `s${number}`, scanner, parent }]);
  }

  /** A step goes with everything that follows it. */
  function drop(id: string) {
    const gone = new Set([id]);
    for (const step of steps) if (step.parent && gone.has(step.parent)) gone.add(step.id);
    setSteps(steps.filter((step) => !gone.has(step.id)));
  }

  const fits = (step: FlowStep) =>
    step.parent !== null || byName.get(step.scanner)?.kinds.includes(inputKind);
  const wrong = steps.some((step) => !fits(step));
  const full = steps.length >= MAX_STEPS;

  const picker = (parent: string | null) => {
    if (!canWrite || full) return null;
    const label =
      parent === null
        ? fill(strings.flowsPage.addAScanOnTheInputkind, { inputKind })
        : strings.flowsPage.thenOnWhatItFinds;
    const offered =
      parent === null ? scanners.filter((item) => item.kinds.includes(inputKind)) : scanners;
    return (
      <Select
        className="h-8 max-w-sm text-xs"
        aria-label={label}
        value=""
        onChange={(event) => add(parent, event.target.value)}
      >
        <option value="">{label}…</option>
        {offered.map((item) => (
          <option key={item.name} value={item.name}>
            {item.label} ({item.kinds.join(', ')}) · {item.interaction}
          </option>
        ))}
      </Select>
    );
  };

  const branch = (parent: string | null) => {
    const children = steps.filter((step) => step.parent === parent);
    return (
      <ul className={cn('space-y-2', parent !== null && 'mt-2 border-l border-border pl-4')}>
        {children.map((step) => {
          const scanner = byName.get(step.scanner);
          return (
            <li key={step.id} data-step={step.id}>
              <div
                className={cn(
                  'flex items-center gap-2 rounded-md border border-border bg-surface-sunken px-3 py-2 text-sm',
                  !fits(step) && 'border-danger-border',
                )}
              >
                {parent !== null ? (
                  <CornerDownRight className="h-4 w-4 shrink-0 text-faint" aria-hidden />
                ) : null}
                <div className="min-w-0 flex-1">
                  <p className="font-medium">{scanner?.label ?? step.scanner}</p>
                  <p
                    className="truncate text-xs text-muted"
                    title={
                      scanner
                        ? fill(strings.flowsPage.acceptsKinds, { kinds: scanner.kinds.join(', ') })
                        : strings.flowsPage.unknownScanner
                    }
                  >
                    {fits(step)
                      ? fill(strings.flowsPage.onKinds, {
                          kinds: scanner?.kinds.join(', ') ?? strings.flowsPage.unknownScanner,
                        })
                      : fill(strings.flowsPage.doesNotAcceptAInputkind, { inputKind })}
                  </p>
                </div>
                {scanner ? (
                  <Badge tone={INTERACTION_TONE[scanner.interaction]}>{scanner.interaction}</Badge>
                ) : null}
                {canWrite ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    aria-label={fill(strings.flowsPage.removeLabelAndWhatFollowsIt, {
                      label: scanner?.label ?? step.scanner,
                    })}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                    onClick={() => drop(step.id)}
                  />
                ) : null}
              </div>
              {branch(step.id)}
            </li>
          );
        })}
        {canWrite && !full ? <li>{picker(parent)}</li> : null}
      </ul>
    );
  };

  return (
    <Card>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onSave({
            name: name.trim(),
            description: description.trim(),
            input_kind: inputKind,
            steps,
          });
        }}
      >
        <div className="grid gap-x-3 sm:grid-cols-[1fr_12rem]">
          <Field label={strings.common.name} htmlFor="flow-name" required>
            <Input
              id="flow-name"
              value={name}
              maxLength={120}
              required
              readOnly={!canWrite}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <Field label={strings.flowsPage.startsFrom} htmlFor="flow-kind">
            <Select
              id="flow-kind"
              value={inputKind}
              disabled={!canWrite}
              onChange={(e) => setInputKind(e.target.value)}
            >
              {(inputs.length > 0 ? inputs : KINDS).map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        {canWrite ? (
          <Field label={strings.common.description} htmlFor="flow-desc">
            <Input
              id="flow-desc"
              value={description}
              maxLength={512}
              onChange={(e) => setDescription(e.target.value)}
            />
          </Field>
        ) : (
          description && <p className="text-sm text-muted">{description}</p>
        )}
        <p className="field-label">{strings.flowsPage.steps}</p>
        {branch(null)}
        {full ? (
          <p className="mt-2 text-xs text-muted">
            {fill(strings.flowsPage.aFlowHoldsAtMostMaxstepsSteps, { maxsteps: MAX_STEPS })}
          </p>
        ) : null}
        <p className="mt-3 text-xs text-faint">
          {strings.flowsPage.aStepRunsOnEveryNodeOfAKindItAccepts}
        </p>
        {flow?.built_in ? (
          <p className="mt-3 text-sm text-muted">
            {strings.flowsPage.thisFlowShipsWithTheApplication}
          </p>
        ) : null}
        {!canWrite && onCopy ? (
          <Button
            type="button"
            className="mt-4"
            icon={<Copy className="h-4 w-4" aria-hidden />}
            onClick={onCopy}
          >
            {strings.flowsPage.copyAndEdit}
          </Button>
        ) : null}
        {canWrite ? (
          <div className="mt-4 flex gap-2">
            <Button
              type="submit"
              variant="primary"
              loading={saving}
              disabled={steps.length === 0 || wrong}
            >
              {strings.flowsPage.saveTheFlow}
            </Button>
            {onCopy ? (
              <Button
                type="button"
                icon={<Copy className="h-4 w-4" aria-hidden />}
                onClick={onCopy}
              >
                {strings.common.copy}
              </Button>
            ) : null}
            {flow ? (
              <Button type="button" variant="danger" onClick={() => onDelete(flow.id)}>
                {strings.common.delete}
              </Button>
            ) : null}
          </div>
        ) : null}
      </form>
    </Card>
  );
}
