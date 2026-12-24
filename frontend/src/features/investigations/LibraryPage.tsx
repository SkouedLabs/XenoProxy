/** What a graph can use: every scanner, the enrichers declared here, the custom node kinds. */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { Link, Navigate, useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { useAuth } from '@/app/auth-context';
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Field,
  Input,
  Segmented,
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
  type CustomKind,
  type KindBody,
} from './api';
import { ICON_CHOICES, INTERACTION_TONE, useCustomKinds } from './kinds';
import { Suggestions } from './panels';
import { TemplatesTab } from './TemplateEditor';

type Tab = 'scanners' | 'enrichers' | 'kinds';

export function LibraryPage() {
  const availability = useInvestigationAvailability();
  if (availability.isLoading) return <Skeleton className="h-24" />;
  if (!availability.data?.enabled) return <Navigate to="/scan" replace />;
  return <Library />;
}

function Library() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const manages = can('plugins:manage');
  const asked = params.get('tab');
  const tab: Tab = asked === 'kinds' || (asked === 'enrichers' && manages) ? asked : 'scanners';
  return (
    <div>
      <Suggestions />
      <PageHeader
        breadcrumb={[strings.common.investigations, strings.common.library]}
        title={strings.common.library}
        description={strings.libraryPage.theScansAGraphCanRunTheOnesDeclared}
        actions={
          <>
            <Badge tone="warning">{strings.common.experimental}</Badge>
            <Link to="/investigations">
              <Button variant="ghost" size="sm">
                {strings.common.allInvestigations}
              </Button>
            </Link>
          </>
        }
      />
      <Segmented<Tab>
        className="mb-4"
        label={strings.common.library}
        value={tab}
        onChange={(next) => setParams(next === 'scanners' ? {} : { tab: next }, { replace: true })}
        options={[
          { value: 'scanners', label: strings.common.scans },
          ...(manages
            ? [{ value: 'enrichers' as const, label: strings.libraryPage.declaredEnrichers }]
            : []),
          { value: 'kinds', label: strings.libraryPage.nodeKinds },
        ]}
      />
      {tab === 'scanners' ? (
        <Scanners />
      ) : tab === 'enrichers' ? (
        <TemplatesTab />
      ) : (
        <Kinds canWrite={can('jobs:write')} />
      )}
    </div>
  );
}

function Scanners() {
  const scanners = useQuery({
    queryKey: ['investigations', 'library'],
    queryFn: investigationsApi.library,
  });
  const [term, setTerm] = useState('');
  const [kind, setKind] = useState('');
  const [state, setState] = useState<'all' | 'ready' | 'blocked'>('all');
  if (scanners.error) return <ErrorBanner message={messageOf(scanners.error)} />;
  if (!scanners.data) return <Skeleton className="h-64" />;
  const needle = term.trim().toLowerCase();
  const kinds = [...new Set(scanners.data.flatMap((item) => item.kinds))].sort();
  const found = scanners.data.filter(
    (item) =>
      `${item.label} ${item.name} ${item.description}`.toLowerCase().includes(needle) &&
      (!kind || item.kinds.includes(kind)) &&
      (state === 'all' || (state === 'ready') === (item.reason === null)),
  );
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Input
          className="h-8 w-56 text-xs"
          placeholder={strings.libraryPage.findAScan}
          aria-label={strings.libraryPage.findAScan}
          value={term}
          onChange={(event) => setTerm(event.target.value)}
        />
        <Select
          className="h-8 w-40 text-xs"
          aria-label={strings.libraryPage.kindItAccepts}
          value={kind}
          onChange={(event) => setKind(event.target.value)}
        >
          <option value="">{strings.libraryPage.anyKind}</option>
          {kinds.map((item) => (
            <option key={item} value={item}>
              {item}
            </option>
          ))}
        </Select>
        <Select
          className="h-8 w-36 text-xs"
          aria-label={strings.common.state}
          value={state}
          onChange={(event) => setState(event.target.value as typeof state)}
        >
          <option value="all">{strings.libraryPage.anyState}</option>
          <option value="ready">{strings.libraryPage.ready}</option>
          <option value="blocked">{strings.libraryPage.notUsableYet}</option>
        </Select>
        <span className="text-xs text-muted">
          {fill(strings.libraryPage.countOfCount2, {
            count: found.length,
            count2: scanners.data.length,
          })}
        </span>
      </div>
      <Card bodyClassName="p-0">
        <ul className="divide-y divide-border-subtle text-sm">
          {found.map((item) => (
            <li key={item.name} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5">
              <div className="min-w-64 flex-1">
                <p className={cn('font-medium', item.reason && 'text-muted')}>{item.label}</p>
                <p className="text-xs text-muted">{item.description}</p>
                {item.reason ? <p className="text-xs text-warning">{item.reason}</p> : null}
              </div>
              <span className="text-xs text-faint">{item.kinds.join(', ')}</span>
              <span className="flex gap-1">
                <Badge tone={INTERACTION_TONE[item.interaction]}>{item.interaction}</Badge>
                <Badge>
                  {item.declared
                    ? strings.libraryPage.declaredHere
                    : item.family === 'enricher'
                      ? strings.libraryPage.graphOnly
                      : strings.libraryPage.scanAndGraph}
                </Badge>
              </span>
            </li>
          ))}
          {found.length === 0 ? (
            <li className="px-4 py-6 text-center text-muted">
              {strings.libraryPage.noScanMatches}
            </li>
          ) : null}
        </ul>
      </Card>
    </>
  );
}

const EMPTY: KindBody = { name: '', label: '', icon: 'circle', colour: '#3b82f6', fields: [] };

function Kinds({ canWrite }: { canWrite: boolean }) {
  const kinds = useCustomKinds();
  const [open, setOpen] = useState<string | null>(null);
  if (kinds.error) return <ErrorBanner message={messageOf(kinds.error)} />;
  if (!kinds.data) return <Skeleton className="h-64" />;
  const current = kinds.data.find((kind) => kind.id === open);
  return (
    <div className="grid items-start gap-4 lg:grid-cols-[17rem_minmax(0,1fr)]">
      <Card
        title={strings.libraryPage.customKinds}
        actions={
          canWrite ? (
            <Button
              size="sm"
              icon={<Plus className="h-4 w-4" aria-hidden />}
              onClick={() => setOpen('new')}
            >
              {strings.common.new}
            </Button>
          ) : undefined
        }
      >
        {kinds.data.length === 0 ? (
          <p className="text-sm text-muted">
            {strings.libraryPage.noneYetAVehicleABankAccountABadge}
          </p>
        ) : null}
        <ul className="space-y-1">
          {kinds.data.map((kind) => {
            const Icon = ICON_CHOICES[kind.icon] ?? ICON_CHOICES.circle;
            return (
              <li key={kind.id}>
                <button
                  type="button"
                  onClick={() => setOpen(kind.id)}
                  className={cn(
                    'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm hover:bg-surface-hover',
                    open === kind.id && 'bg-primary-soft',
                  )}
                >
                  {Icon ? (
                    <Icon className="h-4 w-4 shrink-0" color={kind.colour} aria-hidden />
                  ) : null}
                  <span className="min-w-0 flex-1 truncate" title={kind.label}>
                    {kind.label}
                  </span>
                  <span className="text-xs text-faint">{kind.name}</span>
                </button>
              </li>
            );
          })}
        </ul>
      </Card>
      {current || open === 'new' ? (
        <KindForm
          key={open}
          kind={current}
          canWrite={canWrite}
          onClose={() => setOpen(null)}
          onSaved={setOpen}
        />
      ) : null}
    </div>
  );
}

function KindForm({
  kind,
  canWrite,
  onClose,
  onSaved,
}: {
  kind: CustomKind | undefined;
  canWrite: boolean;
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [body, setBody] = useState<KindBody>(kind ?? EMPTY);
  const [fields, setFields] = useState((kind?.fields ?? []).join('\n'));
  const reload = () => queryClient.invalidateQueries({ queryKey: ['investigations', 'kinds'] });
  const save = useMutation({
    mutationFn: () =>
      investigationsApi.saveKind(kind?.id ?? null, {
        name: body.name.trim(),
        label: body.label.trim(),
        icon: body.icon,
        colour: body.colour,
        fields: fields
          .split('\n')
          .map((field) => field.trim())
          .filter(Boolean),
      }),
    onSuccess: async (saved) => {
      await reload();
      toast.success(strings.libraryPage.kindSaved, saved.label);
      onSaved(saved.id);
    },
    onError: (error) => toast.error(strings.libraryPage.theKindWasRefused, messageOf(error)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => investigationsApi.removeKind(id),
    onSuccess: async () => {
      await reload();
      onClose();
    },
    onError: (error) => toast.error(strings.libraryPage.theKindWasNotDeleted, messageOf(error)),
  });
  return (
    <Card title={kind ? kind.label : strings.libraryPage.newKind}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <fieldset disabled={!canWrite}>
          <div className="grid gap-x-3 sm:grid-cols-3">
            <Field label={strings.libraryPage.label} htmlFor="kind-label" required>
              <Input
                id="kind-label"
                required
                maxLength={64}
                value={body.label}
                onChange={(e) => setBody({ ...body, label: e.target.value })}
              />
            </Field>
            <Field
              label={strings.libraryPage.nameInTheGraph}
              htmlFor="kind-name"
              required
              hint={strings.libraryPage.lowerCaseLettersDigitsUnderscores}
            >
              <Input
                id="kind-name"
                required
                pattern="[a-z][a-z0-9_]{0,31}"
                value={body.name}
                onChange={(e) => setBody({ ...body, name: e.target.value })}
              />
            </Field>
            <Field label={strings.libraryPage.colour} htmlFor="kind-colour">
              <input
                id="kind-colour"
                type="color"
                className="h-9 w-16 cursor-pointer rounded-md border border-border bg-surface-raised p-1"
                value={body.colour}
                onChange={(e) => setBody({ ...body, colour: e.target.value })}
              />
            </Field>
          </div>
          <p className="field-label">{strings.libraryPage.icon}</p>
          <div
            className="mb-4 flex flex-wrap gap-1"
            role="group"
            aria-label={strings.libraryPage.icon}
          >
            {Object.entries(ICON_CHOICES).map(([name, Icon]) => (
              <button
                key={name}
                type="button"
                title={name}
                aria-label={name}
                aria-pressed={body.icon === name}
                onClick={() => setBody({ ...body, icon: name })}
                className={cn(
                  'grid h-8 w-8 place-items-center rounded-md border hover:bg-surface-hover',
                  body.icon === name ? 'border-primary bg-primary-soft' : 'border-transparent',
                )}
              >
                <Icon className="h-4 w-4" color={body.colour} aria-hidden />
              </button>
            ))}
          </div>
          <Field
            label={strings.libraryPage.fields}
            htmlFor="kind-fields"
            hint={strings.libraryPage.oneALineOfferedAsPropertiesWhenANode}
          >
            <textarea
              id="kind-fields"
              rows={4}
              className="input h-auto py-2 text-sm"
              value={fields}
              onChange={(event) => setFields(event.target.value)}
            />
          </Field>
        </fieldset>
        {canWrite ? (
          <div className="flex gap-2">
            <Button type="submit" variant="primary" loading={save.isPending}>
              {strings.libraryPage.saveTheKind}
            </Button>
            {kind ? (
              <Button
                type="button"
                variant="danger"
                icon={<Trash2 className="h-4 w-4" aria-hidden />}
                onClick={() => {
                  if (
                    window.confirm(
                      fill(strings.libraryPage.deleteTheKindLabelItsNodesStay, {
                        label: kind.label,
                      }),
                    )
                  )
                    remove.mutate(kind.id);
                }}
              >
                {strings.common.delete}
              </Button>
            ) : null}
          </div>
        ) : null}
      </form>
    </Card>
  );
}
