/** Playbook management.
 *
 * A playbook names the plugins of each phase. The three lists are separate
 * because the phases are: analyzers enrich, connectors publish the result,
 * pivots derive the next observable. Only the analyzer list is mandatory —
 * connectors and pivots act on an analysis, so there has to be one.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, Save, Trash2, X } from 'lucide-react';
import { useState } from 'react';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Field, Input, Select, Skeleton } from '@/components/ui';
import { TLP_LEVELS, TlpBadge } from '@/components/ui/TlpBadge';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { fill, strings } from '@/lib/i18n';
import type { ObservableType, Playbook, PluginType, Tlp } from '@/lib/types';
import { adminApi, type PlaybookPayload } from '../api';

const OBSERVABLE_TYPES: ObservableType[] = [
  'ip',
  'domain',
  'url',
  'hash',
  'file',
  'phone',
  'crypto',
  'generic',
];

const EMPTY: PlaybookPayload = {
  name: '',
  description: '',
  observable_types: [],
  analyzers: [],
  connectors: [],
  pivots: [],
  tlp: 'amber',
  enabled: true,
};

/** The phase lists, in the order the orchestrator runs them. */
const PHASES: {
  key: 'analyzers' | 'connectors' | 'pivots';
  type: PluginType;
  legend: string;
  hint: string;
}[] = [
  {
    key: 'analyzers',
    type: 'analyzer',
    legend: strings.common.analyzers,
    hint: strings.playbooksPage.runFirstConcurrentlyAndDecideThe,
  },
  {
    key: 'connectors',
    type: 'connector',
    legend: strings.playbooksPage.connectors,
    hint: strings.playbooksPage.runOnceAVerdictExistsAndPublishThe,
  },
  {
    key: 'pivots',
    type: 'pivot',
    legend: strings.common.pivots,
    hint: strings.playbooksPage.runLastAndCreateAChildJobPer,
  },
];

function PlaybookForm({
  initial,
  pluginNames,
  onCancel,
  onSubmit,
  submitting,
}: {
  initial: PlaybookPayload;
  pluginNames: Record<PluginType, string[]>;
  onCancel: () => void;
  onSubmit: (payload: PlaybookPayload) => void;
  submitting: boolean;
}) {
  const [draft, setDraft] = useState<PlaybookPayload>(initial);

  function toggleType(type: ObservableType) {
    setDraft((previous) => ({
      ...previous,
      observable_types: previous.observable_types.includes(type)
        ? previous.observable_types.filter((entry) => entry !== type)
        : [...previous.observable_types, type],
    }));
  }

  function togglePlugin(phase: 'analyzers' | 'connectors' | 'pivots', name: string) {
    setDraft((previous) => ({
      ...previous,
      [phase]: previous[phase].includes(name)
        ? previous[phase].filter((entry) => entry !== name)
        : [...previous[phase], name],
    }));
  }

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit(draft);
      }}
      className="p-4"
    >
      <Field label={strings.common.name} htmlFor="playbook-name" required>
        <Input
          id="playbook-name"
          value={draft.name}
          maxLength={128}
          required
          onChange={(event) => setDraft((previous) => ({ ...previous, name: event.target.value }))}
        />
      </Field>
      <Field label={strings.common.description} htmlFor="playbook-description">
        <Input
          id="playbook-description"
          value={draft.description}
          maxLength={512}
          onChange={(event) =>
            setDraft((previous) => ({ ...previous, description: event.target.value }))
          }
        />
      </Field>
      <Field
        label={strings.playbooksPage.tlpLevel}
        htmlFor="playbook-tlp"
        hint={strings.playbooksPage.theLevelAScanStartsAtWhenItRunsThis}
      >
        <Select
          id="playbook-tlp"
          value={draft.tlp}
          onChange={(event) =>
            setDraft((previous) => ({ ...previous, tlp: event.target.value as Tlp }))
          }
        >
          {TLP_LEVELS.map((level) => (
            <option key={level} value={level}>
              {fill(strings.playbooksPage.tlpLevel2, { level: level.toUpperCase() })}
            </option>
          ))}
        </Select>
      </Field>

      <fieldset className="mb-4">
        <legend className="field-label">
          {strings.playbooksPage.observableTypesEmptyMeansEveryType}
        </legend>
        <div className="flex flex-wrap gap-3">
          {OBSERVABLE_TYPES.map((type) => (
            <label key={type} className="flex items-center gap-1.5 text-sm">
              <input
                type="checkbox"
                className="h-4 w-4"
                checked={draft.observable_types.includes(type)}
                onChange={() => toggleType(type)}
              />
              {type}
            </label>
          ))}
        </div>
      </fieldset>

      {PHASES.map((phase) => (
        <fieldset key={phase.key} className="mb-4">
          <legend className="field-label">
            {fill(strings.playbooksPage.legendCountSelected, {
              legend: phase.legend,
              count: draft[phase.key].length,
            })}
          </legend>
          <p className="mb-2 text-xs text-muted">{phase.hint}</p>
          {pluginNames[phase.type].length === 0 ? (
            <p className="text-xs text-muted">
              {fill(strings.playbooksPage.noTypeIsRegisteredOnThisInstance, { type: phase.type })}
            </p>
          ) : (
            <div className="grid gap-2 sm:grid-cols-3">
              {pluginNames[phase.type].map((name) => (
                <label key={name} className="flex items-center gap-1.5 text-sm">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={draft[phase.key].includes(name)}
                    onChange={() => togglePlugin(phase.key, name)}
                  />
                  {name}
                </label>
              ))}
            </div>
          )}
        </fieldset>
      ))}

      <label className="mb-4 flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          className="h-4 w-4"
          checked={draft.enabled}
          onChange={(event) =>
            setDraft((previous) => ({ ...previous, enabled: event.target.checked }))
          }
        />
        {strings.playbooksPage.availableToAnalysts}
      </label>

      <div className="flex justify-end gap-2">
        <Button type="button" onClick={onCancel} icon={<X className="h-4 w-4" aria-hidden />}>
          {strings.common.cancel}
        </Button>
        <Button
          type="submit"
          variant="primary"
          loading={submitting}
          disabled={!draft.name.trim() || draft.analyzers.length === 0}
          icon={<Save className="h-4 w-4" aria-hidden />}
        >
          {strings.common.save}
        </Button>
      </div>
    </form>
  );
}

export function PlaybooksPage() {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [editing, setEditing] = useState<Playbook | 'new' | null>(null);

  const playbooksQuery = useQuery({ queryKey: ['playbooks'], queryFn: adminApi.playbooks });
  const pluginsQuery = useQuery({
    queryKey: ['admin', 'plugins'],
    queryFn: () => adminApi.plugins(),
  });

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: ['playbooks'] });
  }

  const saveMutation = useMutation({
    mutationFn: (payload: PlaybookPayload) =>
      editing && editing !== 'new'
        ? adminApi.updatePlaybook(editing.id, payload)
        : adminApi.createPlaybook(payload),
    onSuccess: () => {
      toast.success(strings.playbooksPage.thePlaybookHasBeenSaved);
      setEditing(null);
      invalidate();
    },
    onError: (error) => {
      toast.error(
        strings.playbooksPage.thePlaybookCouldNotBeSaved,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => adminApi.deletePlaybook(id),
    onSuccess: () => {
      toast.success(strings.playbooksPage.thePlaybookHasBeenDeleted);
      invalidate();
    },
    onError: (error) => {
      toast.error(
        strings.playbooksPage.thePlaybookCouldNotBeDeleted,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const pluginNames: Record<PluginType, string[]> = {
    analyzer: [],
    connector: [],
    pivot: [],
  };
  for (const plugin of pluginsQuery.data ?? []) {
    pluginNames[plugin.plugin_type].push(plugin.name);
  }

  return (
    <div className="mx-auto max-w-4xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.playbooksPage.playbooks]}
        title={strings.playbooksPage.playbooks}
        description={strings.playbooksPage.presetPluginPipelinesOfferedTo}
        actions={
          <Button
            variant="primary"
            onClick={() => setEditing('new')}
            icon={<Plus className="h-4 w-4" aria-hidden />}
          >
            {strings.playbooksPage.newPlaybook}
          </Button>
        }
      />

      {editing ? (
        <Card
          title={
            editing === 'new'
              ? strings.playbooksPage.newPlaybook
              : fill(strings.playbooksPage.editName, { name: editing.name })
          }
          className="mb-4"
        >
          <PlaybookForm
            initial={
              editing === 'new'
                ? EMPTY
                : {
                    name: editing.name,
                    description: editing.description,
                    observable_types: editing.observable_types,
                    analyzers: editing.analyzers,
                    connectors: editing.connectors ?? [],
                    pivots: editing.pivots ?? [],
                    tlp: editing.tlp ?? 'amber',
                    enabled: editing.enabled,
                  }
            }
            pluginNames={pluginNames}
            onCancel={() => setEditing(null)}
            onSubmit={(payload) => saveMutation.mutate(payload)}
            submitting={saveMutation.isPending}
          />
        </Card>
      ) : null}

      {playbooksQuery.isLoading ? (
        <Skeleton className="h-40" />
      ) : playbooksQuery.error ? (
        <ErrorBanner
          message={
            playbooksQuery.error instanceof ApiError
              ? playbooksQuery.error.message
              : strings.playbooksPage.thePlaybooksCouldNotBeLoaded
          }
          onRetry={() => void playbooksQuery.refetch()}
        />
      ) : (
        <div className="space-y-3">
          {(playbooksQuery.data ?? []).map((playbook) => (
            <Card
              key={playbook.id}
              title={
                <span className="flex flex-wrap items-center gap-2">
                  {playbook.name}
                  {playbook.is_builtin ? (
                    <Badge tone="info">{strings.playbooksPage.builtIn}</Badge>
                  ) : null}
                  {(playbook.pivots ?? []).length > 0 ? (
                    <Badge
                      tone="warning"
                      title={strings.playbooksPage.jobsRunFromThisPlaybookMayCreate}
                    >
                      {strings.playbooksPage.createsChildJobs}
                    </Badge>
                  ) : null}
                  {(playbook.connectors ?? []).length > 0 ? (
                    <Badge
                      tone="info"
                      title={strings.playbooksPage.resultsFromThisPlaybookArePublished}
                    >
                      {strings.playbooksPage.exportsResults}
                    </Badge>
                  ) : null}
                  {playbook.enabled ? (
                    <Badge tone="success">{strings.playbooksPage.available}</Badge>
                  ) : (
                    <Badge>{strings.playbooksPage.hidden}</Badge>
                  )}
                </span>
              }
              description={playbook.description}
              actions={
                <>
                  <TlpBadge tlp={playbook.tlp} className="px-2.5 py-1 text-xs" />
                  <Button onClick={() => setEditing(playbook)}>{strings.common.edit}</Button>
                  {playbook.is_builtin ? null : (
                    <Button
                      variant="danger"
                      aria-label={fill(strings.playbooksPage.deleteThePlaybookName, {
                        name: playbook.name,
                      })}
                      onClick={() => {
                        if (
                          window.confirm(
                            fill(strings.playbooksPage.deleteThePlaybookName2, {
                              name: playbook.name,
                            }),
                          )
                        ) {
                          deleteMutation.mutate(playbook.id);
                        }
                      }}
                      icon={<Trash2 className="h-4 w-4" aria-hidden />}
                    />
                  )}
                </>
              }
            >
              <p className="mb-2 text-xs text-muted">
                {fill(strings.playbooksPage.typesObservabletypes, {
                  observabletypes:
                    playbook.observable_types.join(', ') || strings.playbooksPage.everyType,
                })}
              </p>
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-1">
                  <span className="mr-1 text-xs text-muted">{strings.playbooksPage.analyzers}</span>
                  {playbook.analyzers.map((name) => (
                    <Badge key={name}>{name}</Badge>
                  ))}
                </div>
                {(playbook.connectors ?? []).length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="mr-1 text-xs text-muted">
                      {strings.playbooksPage.connectors2}
                    </span>
                    {playbook.connectors.map((name) => (
                      <Badge key={name} tone="info">
                        {name}
                      </Badge>
                    ))}
                  </div>
                ) : null}
                {(playbook.pivots ?? []).length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="mr-1 text-xs text-muted">{strings.playbooksPage.pivots}</span>
                    {playbook.pivots.map((name) => (
                      <Badge key={name} tone="warning">
                        {name}
                      </Badge>
                    ))}
                  </div>
                ) : null}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
