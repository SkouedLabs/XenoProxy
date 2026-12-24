/**
 * Instance settings: vertical tabs on the left, one section saved at a time.
 *
 * The selected tab lives in the URL, so a link points at a section and the back
 * button works. Saving is per section, because a section is validated as a
 * whole on the backend and a partial save would be a partial subsystem.
 */

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Upload } from 'lucide-react';
import { useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Button, Card, ErrorBanner, Skeleton } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { fill, strings } from '@/lib/i18n';
import type { ProbeResult, SectionValues } from '@/lib/types';
import { confirmLeave } from '@/lib/useUnsavedChanges';
import { ScalarSection } from './ScalarSection';
import { AssistantProfiles, PROFILE_OWNED } from './AssistantProfiles';
import { McpInfo } from './McpInfo';
import { PROXY_OWNED, ProxyProfiles } from './ProxyProfiles';
import { SectionForm } from './SectionForm';
import { settingsApi } from './api';

type TabKind = 'scalar' | 'section';

interface Tab {
  id: string;
  label: string;
  kind: TabKind;
  description: string;
  /** The probe's target field, for the sections whose test needs one. */
  testTarget?: { label: string; placeholder: string; required?: boolean };
  /** A section with no probe gets no Test button. */
  testable?: boolean;
}

const SECURITY_TAB: Tab = {
  id: 'security',
  label: strings.settingsPage.security,
  kind: 'scalar',
  description: strings.settingsPage.sessionsTwoFactorRequirementsAndWhat,
};

const TABS: Tab[] = [
  SECURITY_TAB,
  {
    id: 'scanning',
    label: strings.settingsPage.scanning,
    kind: 'scalar',
    description: strings.settingsPage.defaultsForANewJobCacheReuse,
  },
  {
    id: 'retention',
    label: strings.settingsPage.retention,
    kind: 'scalar',
    description: strings.settingsPage.howLongJobsAndInactiveAccountsAre,
  },
  {
    id: 'network',
    label: strings.settingsPage.networkCertificates,
    kind: 'section',
    description: strings.settingsPage.theProxyEveryOutboundCallGoesThrough,
    testable: true,
    testTarget: {
      label: strings.settingsPage.addressToFetch,
      placeholder: strings.settingsPage.httpsExampleCom,
    },
  },
  {
    id: 'assistant',
    label: strings.common.assistant,
    kind: 'section',
    description: strings.settingsPage.theChatbotAndItsInferenceServerThe,
    testable: true,
  },
  {
    id: 'oidc',
    label: strings.settingsPage.singleSignOn,
    kind: 'section',
    description: strings.settingsPage.openidConnectAFieldPinnedByThe,
    testable: true,
  },
  {
    id: 'ldap',
    label: strings.settingsPage.directory,
    kind: 'section',
    description: strings.settingsPage.ldapsOrStarttlsAuthenticationAgainst,
    testable: true,
    testTarget: { label: strings.settingsPage.accountToLookUpOptional, placeholder: 'jdoe' },
  },
  {
    id: 'smtp',
    label: strings.settingsPage.eMail,
    kind: 'section',
    description: strings.settingsPage.theOutgoingMailServerThe,
    testable: true,
    testTarget: {
      label: strings.settingsPage.sendATestMessageTo,
      placeholder: strings.settingsPage.youExampleCom,
      required: true,
    },
  },
  {
    id: 'notifications',
    label: strings.settingsPage.notifications,
    kind: 'section',
    description: strings.settingsPage.whoHearsAboutAJobThatFinishedWithA,
    testable: true,
  },
  {
    id: 'legal',
    label: strings.settingsPage.legalNotices,
    kind: 'section',
    description: strings.settingsPage.theTermsAnAnalystAcceptsAtSignInAnd,
  },
  {
    id: 'investigations',
    label: strings.settingsPage.investigationsExperimental,
    kind: 'section',
    description: strings.settingsPage.relationalCaseGraphsGrownByRight,
  },
  {
    id: 'mcp',
    label: strings.settingsPage.mcpServers,
    kind: 'section',
    description: strings.settingsPage.theTwoEndpointsAnAiAgentDrives,
  },
];

function ProbeOutcome({ result }: { result: ProbeResult }) {
  return (
    <div
      className={`mt-4 rounded-lg border p-3.5 text-sm ${
        result.ok ? 'border-success-border bg-success-soft' : 'border-danger-border bg-danger-soft'
      }`}
      role="status"
    >
      <p className="flex flex-wrap items-center gap-2 font-medium">
        {result.ok ? (
          <Badge tone="success">{strings.settingsPage.reached}</Badge>
        ) : (
          <Badge tone="danger">{strings.settingsPage.failed}</Badge>
        )}
        {result.detail}
        <span className="text-xs text-muted">
          {fill(strings.settingsPage.elapsedmsMs, { elapsedms: result.elapsed_ms })}
        </span>
      </p>
      {result.route ? (
        <p className="mt-1 text-xs text-muted">
          {fill(strings.settingsPage.routeRoute, { route: result.route })}
        </p>
      ) : null}
      {result.models?.length ? (
        <p className="mt-1 text-xs text-muted">
          {fill(strings.settingsPage.modelsModels, { models: result.models.join(', ') })}
        </p>
      ) : null}
      {result.found ? (
        <pre className="mt-2 overflow-x-auto rounded bg-surface-sunken p-2 text-xs">
          {JSON.stringify(result.found, null, 2)}
        </pre>
      ) : null}
    </div>
  );
}

export function InstanceSettingsPage() {
  const [params, setParams] = useSearchParams();
  const queryClient = useQueryClient();
  const toast = useToast();
  const fileInput = useRef<HTMLInputElement>(null);
  const [probe, setProbe] = useState<Record<string, ProbeResult>>({});

  const active = params.get('tab') ?? SECURITY_TAB.id;
  const tab = TABS.find((entry) => entry.id === active) ?? SECURITY_TAB;

  const query = useQuery({ queryKey: ['admin', 'settings'], queryFn: settingsApi.read });

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: ['admin', 'settings'] });
    void queryClient.invalidateQueries({ queryKey: ['assistant'] });
    void queryClient.invalidateQueries({ queryKey: ['investigations'] });
  }

  function reportError(title: string) {
    return (error: unknown) =>
      toast.error(
        title,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
  }

  const scalarMutation = useMutation({
    mutationFn: settingsApi.patchScalars,
    onSuccess: (result) => {
      toast.success(
        fill(strings.settingsPage.countSettingSSaved, { count: result.applied.length }),
      );
      invalidate();
    },
    onError: reportError(strings.settingsPage.theSettingsWereRefused),
  });

  const sectionMutation = useMutation({
    mutationFn: (values: SectionValues) => settingsApi.saveSection(tab.id, values),
    onSuccess: () => {
      toast.success(fill(strings.settingsPage.labelSaved, { label: tab.label }));
      invalidate();
    },
    onError: reportError(fill(strings.settingsPage.labelWasRefused, { label: tab.label })),
  });

  const testMutation = useMutation({
    mutationFn: ({ values, target }: { values: SectionValues; target: string }) =>
      settingsApi.testSection(tab.id, values, target || undefined),
    onSuccess: (result) => setProbe((previous) => ({ ...previous, [tab.id]: result })),
    onError: reportError(strings.settingsPage.theTestCouldNotBeRun),
  });

  const exportMutation = useMutation({
    mutationFn: settingsApi.exportConfiguration,
    onSuccess: (exported) => {
      const blob = new Blob([JSON.stringify(exported, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'xenoproxy-configuration.json';
      link.click();
      URL.revokeObjectURL(url);
      toast.success(
        strings.settingsPage.configurationExported,
        strings.settingsPage.itCarriesNoCredential,
      );
    },
    onError: reportError(strings.settingsPage.theExportFailed),
  });

  const importMutation = useMutation({
    mutationFn: settingsApi.importConfiguration,
    onSuccess: (result) => {
      toast.success(
        strings.settingsPage.configurationImported,
        fill(strings.settingsPage.countSectionSCount2SettingS, {
          count: result.sections.length,
          count2: result.settings.length,
        }),
      );
      invalidate();
    },
    onError: reportError(strings.settingsPage.theConfigurationWasRefused),
  });

  function onFileChosen(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    void file.text().then((text) => {
      try {
        importMutation.mutate(JSON.parse(text));
      } catch {
        toast.error(strings.settingsPage.theFileIsNotValidJson);
      }
    });
  }

  if (query.isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (query.error || !query.data) {
    return (
      <ErrorBanner
        message={
          query.error instanceof ApiError
            ? query.error.message
            : strings.settingsPage.theSettingsCouldNotBeLoaded
        }
        onRetry={() => void query.refetch()}
      />
    );
  }

  const config = query.data;
  const managed = config.managed_by_environment[tab.id] ?? [];
  const probeResult = probe[tab.id];

  return (
    <div className="mx-auto max-w-6xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.common.settings]}
        title={strings.settingsPage.instanceSettings}
        description={strings.settingsPage.whatAppliesToTheWholeDeployment}
        actions={
          <>
            <input
              ref={fileInput}
              type="file"
              accept="application/json"
              className="hidden"
              onChange={onFileChosen}
            />
            <Button
              loading={importMutation.isPending}
              onClick={() => fileInput.current?.click()}
              icon={<Upload className="h-4 w-4" aria-hidden />}
            >
              {strings.common.import}
            </Button>
            <Button
              loading={exportMutation.isPending}
              onClick={() => exportMutation.mutate()}
              icon={<Download className="h-4 w-4" aria-hidden />}
            >
              {strings.settingsPage.export}
            </Button>
          </>
        }
      />

      <div className="grid gap-5 md:grid-cols-[232px_1fr]">
        <nav
          aria-label={strings.settingsPage.settingsSections}
          className="md:sticky md:top-[calc(var(--topbar-height)+1.25rem)] md:self-start"
        >
          <ul className="flex gap-1 overflow-x-auto pb-1 md:flex-col md:overflow-visible md:pb-0">
            {TABS.map((entry) => {
              const active = entry.id === tab.id;
              return (
                <li key={entry.id}>
                  <button
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    onClick={() => {
                      if (active || !confirmLeave()) return;
                      const next = new URLSearchParams(params);
                      next.set('tab', entry.id);
                      setParams(next, { replace: true });
                    }}
                    className={`relative w-full shrink-0 whitespace-nowrap rounded-lg px-3 py-2 text-left text-sm transition-colors duration-fast ease-out focus-visible:shadow-focus focus-visible:outline-none ${
                      active
                        ? 'bg-primary-soft font-medium text-primary'
                        : 'text-muted hover:bg-surface-hover hover:text-content'
                    }`}
                  >
                    {/* The same active marker the main navigation uses, so the
                        two rails read as one system. */}
                    <span
                      className={`absolute left-0 top-1/2 hidden h-5 w-[3px] -translate-y-1/2 rounded-r-pill bg-primary transition-opacity duration-base ease-out md:block ${
                        active ? 'opacity-100' : 'opacity-0'
                      }`}
                      aria-hidden
                    />
                    {entry.label}
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <Card title={tab.label} description={tab.description}>
          {tab.kind === 'scalar' ? (
            <ScalarSection
              key={tab.id}
              specs={config.settings.filter((spec) => spec.section === tab.id)}
              onSave={(values, onSaved) => scalarMutation.mutate(values, { onSuccess: onSaved })}
              saving={scalarMutation.isPending}
            />
          ) : (
            <>
              {tab.id === 'assistant' ? <AssistantProfiles /> : null}
              <SectionForm
                key={tab.id}
                name={tab.id}
                schema={config.section_schemas[tab.id] ?? { properties: {} }}
                stored={config.sections[tab.id] ?? {}}
                managed={managed}
                saving={sectionMutation.isPending}
                testing={testMutation.isPending}
                testTarget={tab.testTarget}
                hidden={
                  tab.id === 'assistant'
                    ? PROFILE_OWNED
                    : tab.id === 'network'
                      ? PROXY_OWNED
                      : undefined
                }
                owned={tab.id === 'network' ? PROXY_OWNED : undefined}
                extra={
                  tab.id === 'network' ? (context) => <ProxyProfiles {...context} /> : undefined
                }
                onSave={(values, onSaved) => sectionMutation.mutate(values, { onSuccess: onSaved })}
                onTest={
                  tab.testable
                    ? (values, target) => testMutation.mutate({ values, target })
                    : undefined
                }
              >
                {tab.id === 'network' ? (
                  <p className="mb-4 text-xs text-muted">
                    {fill(strings.settingsPage.inForceNowOutboundroute, {
                      outboundroute: config.outbound_route,
                    })}
                  </p>
                ) : null}
                {tab.id === 'mcp' ? <McpInfo /> : null}
              </SectionForm>
            </>
          )}

          {probeResult ? <ProbeOutcome result={probeResult} /> : null}
        </Card>
      </div>
    </div>
  );
}
