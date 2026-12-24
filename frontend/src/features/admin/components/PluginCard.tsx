/**
 * One plugin's configuration: credentials, activation, timeout, cache and options.
 *
 * Credentials are write-only. The API returns the last four characters so the
 * administrator can tell which key is in place, and nothing more.
 *
 * The header states what the plugin does to a job rather than only naming it:
 * an operator enabling a connector is allowing data out of the instance, and
 * one enabling a pivot is allowing jobs to create further jobs. Both deserve to
 * be said out loud on the row that turns them on.
 */

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { BookOpen, ExternalLink, HeartPulse, KeyRound, Link2, Save, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { Badge, Button, Field, Input, Select } from '@/components/ui';
import { TLP_LEVELS, TlpBadge } from '@/components/ui/TlpBadge';
import { useToast } from '@/components/ui/Toast';
import { ApiError } from '@/lib/api-client';
import { formatDateTime } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import type { Plugin, PluginType, ProviderInfo, Tlp } from '@/lib/types';
import { adminApi } from '../api';

const TYPE_TONE: Record<PluginType, 'neutral' | 'info' | 'warning'> = {
  analyzer: 'neutral',
  connector: 'info',
  pivot: 'warning',
};

const TYPE_EXPLANATION: Record<PluginType, string> = {
  analyzer: strings.pluginCard.runsDuringTheAnalysisPhaseAndReports,
  connector: strings.pluginCard.runsAfterTheAnalysisAndPublishesThe,
  pivot: strings.pluginCard.runsAfterTheConnectorsAndDerivesThe,
};

function invalidatePluginQueries(queryClient: ReturnType<typeof useQueryClient>) {
  void queryClient.invalidateQueries({ queryKey: ['admin', 'plugins'] });
  void queryClient.invalidateQueries({ queryKey: ['plugins'] });
}

/**
 * What this plugin talks to, and what turning it on requires.
 *
 * Shown above the credential fields rather than behind a documentation link,
 * because the three questions it answers — which service, where do I get a key,
 * what does the free tier allow — are the ones that otherwise leave the plugin
 * half configured while somebody reads a web page.
 */
function ProviderBlock({
  provider,
  documentationUrl,
}: {
  provider: ProviderInfo;
  documentationUrl: string;
}) {
  if (!provider?.name) return null;

  const facts: { label: string; value: string }[] = [
    {
      label: provider.self_hosted
        ? strings.pluginCard.addressYouProvide
        : strings.pluginCard.endpointCalled,
      value: provider.api_base_url,
    },
    { label: strings.pluginCard.freeTier, value: provider.free_tier },
    { label: strings.pluginCard.publishedLimits, value: provider.rate_limit },
    { label: strings.pluginCard.worthKnowing, value: provider.notes },
  ].filter((fact) => fact.value);

  return (
    <section className="mb-4 rounded-lg border border-border bg-surface-sunken p-3">
      <h4 className="flex flex-wrap items-center gap-2 text-sm font-medium">
        <BookOpen className="h-3.5 w-3.5 text-muted" aria-hidden />
        {provider.name}
        {provider.self_hosted ? <Badge tone="info">{strings.pluginCard.youHostIt}</Badge> : null}
      </h4>

      <dl className="mt-2 grid gap-2">
        {facts.map((fact) => (
          <div key={fact.label}>
            <dt className="text-xs font-medium text-faint">{fact.label}</dt>
            <dd className="mt-0.5 break-words text-xs">
              {fact.label === 'Endpoint called' ? (
                <code className="rounded bg-surface px-1.5 py-0.5">{fact.value}</code>
              ) : (
                fact.value
              )}
            </dd>
          </div>
        ))}
      </dl>

      <p className="mt-3 flex flex-wrap gap-3 text-xs">
        {provider.credential_url ? (
          provider.credential_url.startsWith('http') ? (
            <a
              href={provider.credential_url}
              target="_blank"
              rel="noreferrer noopener"
              className="inline-flex items-center gap-1 text-primary hover:underline"
            >
              <KeyRound className="h-3 w-3" aria-hidden />
              {strings.pluginCard.getACredential}
              <ExternalLink className="h-3 w-3" aria-hidden />
            </a>
          ) : (
            <span className="inline-flex items-center gap-1 text-muted">
              <KeyRound className="h-3 w-3" aria-hidden />
              {provider.credential_url}
            </span>
          )
        ) : null}
        {provider.credential_hint ? (
          <span className="text-muted">({provider.credential_hint})</span>
        ) : null}
        {provider.url ? (
          <a
            href={provider.url}
            target="_blank"
            rel="noreferrer noopener"
            className="inline-flex items-center gap-1 text-primary hover:underline"
          >
            <Link2 className="h-3 w-3" aria-hidden />
            {strings.pluginCard.theService}
            <ExternalLink className="h-3 w-3" aria-hidden />
          </a>
        ) : null}
        {documentationUrl ? (
          <a
            href={documentationUrl}
            target="_blank"
            rel="noreferrer noopener"
            className="inline-flex items-center gap-1 text-primary hover:underline"
          >
            <BookOpen className="h-3 w-3" aria-hidden />
            {strings.pluginCard.apiDocumentation}
            <ExternalLink className="h-3 w-3" aria-hidden />
          </a>
        ) : null}
      </p>
    </section>
  );
}

function SecretRow({ plugin, secretName }: { plugin: Plugin; secretName: string }) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [value, setValue] = useState('');
  const hint = plugin.secret_hints[secretName];
  const spec = plugin.secrets.find((entry) => entry.name === secretName);

  const saveMutation = useMutation({
    mutationFn: () => adminApi.setSecret(plugin.name, secretName, value),
    onSuccess: (response) => {
      setValue('');
      toast.success(
        fill(strings.pluginCard.labelSaved, { label: spec?.label ?? secretName }),
        response.details?.hint
          ? fill(strings.pluginCard.endsWithHint, { hint: response.details.hint })
          : undefined,
      );
      invalidatePluginQueries(queryClient);
    },
    onError: (error) => {
      toast.error(
        strings.pluginCard.theCredentialWasRefused,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => adminApi.deleteSecret(plugin.name, secretName),
    onSuccess: () => {
      toast.success(fill(strings.pluginCard.labelDeleted, { label: spec?.label ?? secretName }));
      invalidatePluginQueries(queryClient);
    },
    onError: (error) => {
      toast.error(
        strings.pluginCard.theCredentialCouldNotBeDeleted,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  return (
    <div className="mb-3 rounded-lg border border-border p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-sm font-medium">
          <KeyRound className="h-3.5 w-3.5 text-muted" aria-hidden />
          {spec?.label ?? secretName}
          {spec?.required ? (
            <Badge tone="warning">{strings.pluginCard.required}</Badge>
          ) : (
            <Badge>{strings.pluginCard.optional}</Badge>
          )}
          {spec?.user_overridable ? (
            <Badge tone="info" title={strings.pluginCard.anAnalystMayReplaceThisWithTheirOwn}>
              {strings.pluginCard.analystsMayOverride}
            </Badge>
          ) : null}
        </span>
        {hint ? (
          <Badge tone="success" title={strings.pluginCard.onlyTheLastFourCharactersAreEver}>
            {fill(strings.pluginCard.configuredHint, { hint })}
          </Badge>
        ) : (
          <Badge tone="neutral">{strings.pluginCard.notConfigured}</Badge>
        )}
      </div>

      {spec?.help_text ? <p className="mb-2 text-xs text-muted">{spec.help_text}</p> : null}

      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-[220px] flex-1">
          <label className="sr-only" htmlFor={`${plugin.name}-${secretName}`}>
            {spec?.label ?? secretName}
          </label>
          <Input
            id={`${plugin.name}-${secretName}`}
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder={
              hint
                ? strings.pluginCard.enterANewValueToReplaceIt
                : spec?.placeholder || strings.pluginCard.pasteTheCredential
            }
            value={value}
            onChange={(event) => setValue(event.target.value)}
            maxLength={2048}
          />
        </div>
        <Button
          variant="primary"
          disabled={value.trim().length < 8}
          loading={saveMutation.isPending}
          onClick={() => saveMutation.mutate()}
          icon={<Save className="h-4 w-4" aria-hidden />}
        >
          {strings.common.save}
        </Button>
        {hint ? (
          <Button
            variant="danger"
            loading={deleteMutation.isPending}
            onClick={() => {
              if (
                window.confirm(
                  fill(strings.pluginCard.deleteTheLabelOfLabel2ThePluginWill, {
                    label: spec?.label ?? secretName,
                    label2: plugin.label,
                  }),
                )
              ) {
                deleteMutation.mutate();
              }
            }}
            icon={<Trash2 className="h-4 w-4" aria-hidden />}
            aria-label={fill(strings.pluginCard.deleteTheLabelOfLabel2, {
              label: spec?.label ?? secretName,
              label2: plugin.label,
            })}
          />
        ) : null}
      </div>
    </div>
  );
}

export function PluginCard({ plugin }: { plugin: Plugin }) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [timeout_, setTimeout_] = useState(String(plugin.timeout_seconds));
  const [cacheTtl, setCacheTtl] = useState(String(plugin.cache_ttl_seconds));
  const [options, setOptions] = useState<Record<string, unknown>>(plugin.options ?? {});
  const [expanded, setExpanded] = useState(false);

  const patchMutation = useMutation({
    mutationFn: (patch: Parameters<typeof adminApi.patchPlugin>[1]) =>
      adminApi.patchPlugin(plugin.name, patch),
    onSuccess: () => {
      toast.success(fill(strings.pluginCard.labelUpdated, { label: plugin.label }));
      invalidatePluginQueries(queryClient);
    },
    onError: (error) => {
      toast.error(
        fill(strings.pluginCard.labelCouldNotBeUpdated, { label: plugin.label }),
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const healthMutation = useMutation({
    mutationFn: () => adminApi.healthcheck(plugin.name),
    onSuccess: (result) => {
      if (result.healthy)
        toast.success(
          fill(strings.pluginCard.labelIsReachable, { label: plugin.label }),
          result.detail,
        );
      else
        toast.error(
          fill(strings.pluginCard.labelIsNotReachable, { label: plugin.label }),
          result.detail,
        );
      invalidatePluginQueries(queryClient);
    },
    onError: (error) => {
      toast.error(
        strings.pluginCard.theHealthProbeFailed,
        error instanceof ApiError ? error.message : strings.common.unexpectedFailure,
      );
    },
  });

  const optionEntries = Object.entries(plugin.options_schema ?? {}).filter(
    ([, spec]) => !spec.hidden,
  );
  // A connector is not cacheable and a pivot's decision is specific to one
  // parent job, so the cache field only means something for an analyzer.
  const showsCache = plugin.plugin_type === 'analyzer';

  return (
    <article className="card">
      <header className="flex flex-col gap-3 border-b border-border p-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold">{plugin.label}</h3>
            <Badge
              tone={TYPE_TONE[plugin.plugin_type]}
              title={TYPE_EXPLANATION[plugin.plugin_type]}
            >
              {plugin.plugin_type}
            </Badge>
            {plugin.maturity === 'alpha' ? (
              <Badge tone="warning" title={strings.pluginCard.alphaTestedAgainstMocksOnlyNotYet}>
                {strings.pluginCard.alpha}
              </Badge>
            ) : null}
            {plugin.free_tier ? <Badge tone="success">{strings.pluginCard.freeTier}</Badge> : null}
            {plugin.investigation?.interaction ? (
              <Badge
                tone={plugin.investigation.interaction === 'active' ? 'danger' : 'neutral'}
                title={fill(strings.pluginCard.investigationsGraphScanner, {
                  interaction: plugin.investigation.interaction,
                  reason: plugin.investigation.reason,
                })}
              >
                {fill(
                  plugin.investigation.conditional
                    ? strings.pluginCard.graphInteractionOption
                    : strings.pluginCard.graphInteraction,
                  { interaction: plugin.investigation.interaction },
                )}
              </Badge>
            ) : plugin.investigation ? (
              <Badge tone="neutral" title={plugin.investigation.reason}>
                {strings.pluginCard.notAGraphScanner}
              </Badge>
            ) : null}
            {plugin.tlp_override &&
            TLP_LEVELS.indexOf(plugin.tlp_override) > TLP_LEVELS.indexOf(plugin.max_tlp) ? (
              <Badge
                tone="warning"
                title={fill(strings.pluginCard.raisedAboveWhatThePluginDeclaresTlp, {
                  maxtlp: plugin.max_tlp.toUpperCase(),
                })}
              >
                {strings.pluginCard.raisedAboveItsDeclaredLevel}
              </Badge>
            ) : null}
            {plugin.is_custom ? (
              <Badge tone="primary" title={strings.pluginCard.providedByAnInstalledPluginPackage}>
                {fill(strings.pluginCard.customVPluginversion, {
                  pluginversion: plugin.plugin_version,
                })}
              </Badge>
            ) : null}
            {plugin.enabled ? (
              <Badge tone="success">{strings.common.enabled}</Badge>
            ) : (
              <Badge tone="neutral">{strings.common.disabled}</Badge>
            )}
            {plugin.missing_secrets.length > 0 ? (
              <Badge tone="warning">
                {fill(strings.pluginCard.missingMissingsecrets, {
                  missingsecrets: plugin.missing_secrets.join(', '),
                })}
              </Badge>
            ) : null}
            {plugin.health_ok === false ? (
              <Badge tone="danger" title={plugin.health_detail ?? undefined}>
                {strings.pluginCard.unreachable}
              </Badge>
            ) : null}
          </div>

          <p className="mt-1 break-words text-xs text-muted">{plugin.description}</p>
          <p className="mt-1 text-xs text-muted">{TYPE_EXPLANATION[plugin.plugin_type]}</p>

          <p className="mt-1 break-words text-xs text-muted">
            {plugin.supported_types.length > 0
              ? fill(strings.pluginCard.supportsSupportedtypes, {
                  supportedtypes: plugin.supported_types.join(', '),
                })
              : strings.pluginCard.appliesToEveryObservableType}
            {fill(strings.pluginCard.declaredUpToTlpMaxtlp, {
              maxtlp: plugin.max_tlp.toUpperCase(),
            })}
            {plugin.run_on_verdicts && plugin.run_on_verdicts.length > 0
              ? fill(strings.pluginCard.onlyOnRunonverdicts, {
                  runonverdicts: plugin.run_on_verdicts.join(', '),
                })
              : null}
            {plugin.child_playbook
              ? fill(strings.pluginCard.childrenRunChildplaybook, {
                  childplaybook: plugin.child_playbook,
                })
              : null}
            {plugin.provider?.name ? ` · ${plugin.provider.name}` : null}
          </p>

          {plugin.health_checked_at ? (
            <p className="mt-1 break-words text-xs text-muted">
              {fill(strings.pluginCard.lastProbeHealthcheckedat, {
                healthcheckedat: formatDateTime(plugin.health_checked_at),
              })}

              {plugin.health_detail ? `: ${plugin.health_detail}` : null}
            </p>
          ) : null}
          {plugin.updated_by ? (
            <p className="mt-1 break-words text-xs text-muted">
              {fill(strings.pluginCard.lastChangeByUpdatedbyOnUpdatedat, {
                updatedby: plugin.updated_by,
                updatedat: formatDateTime(plugin.updated_at),
              })}
            </p>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2 lg:shrink-0 lg:justify-end">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              className="h-4 w-4"
              checked={plugin.enabled}
              disabled={patchMutation.isPending || plugin.missing_secrets.length > 0}
              onChange={(event) => patchMutation.mutate({ enabled: event.target.checked })}
            />
            {strings.common.enabled}
          </label>
          <Button
            variant="ghost"
            size="sm"
            loading={healthMutation.isPending}
            onClick={() => healthMutation.mutate()}
            icon={<HeartPulse className="h-4 w-4" aria-hidden />}
            aria-label={fill(strings.pluginCard.probeWhetherLabelIsReachable, {
              label: plugin.label,
            })}
          >
            {strings.pluginCard.probe}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setExpanded((previous) => !previous)}
          >
            {expanded ? strings.pluginCard.hideSettings : strings.common.settings}
          </Button>
        </div>
      </header>

      {expanded ? (
        <div className="p-4">
          <ProviderBlock provider={plugin.provider} documentationUrl={plugin.documentation_url} />

          <h4 className="field-label">{strings.pluginCard.sharingLevelTlp}</h4>
          <div className="mb-4 flex flex-col gap-2 rounded-lg border border-border p-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="text-sm">
                {strings.pluginCard.thisPluginRunsOnJobsUpTo}{' '}
                <TlpBadge tlp={plugin.effective_tlp} className="px-2 py-0.5 text-xs" />
              </p>
              <p className="mt-1 text-xs text-muted">
                {fill(strings.pluginCard.itsDeclaredMaximumIsTlpMaxtlpAHigher, {
                  maxtlp: plugin.max_tlp.toUpperCase(),
                })}
              </p>
            </div>
            <Select
              aria-label={fill(strings.pluginCard.tlpLevelOfLabel, { label: plugin.label })}
              className="h-9 w-full text-sm sm:w-56"
              value={plugin.tlp_override ?? 'default'}
              disabled={patchMutation.isPending}
              onChange={(event) =>
                patchMutation.mutate({ tlp: event.target.value as Tlp | 'default' })
              }
            >
              <option value="default">
                {fill(strings.pluginCard.defaultTlpMaxtlp, {
                  maxtlp: plugin.max_tlp.toUpperCase(),
                })}
              </option>
              {TLP_LEVELS.map((level) => (
                <option key={level} value={level}>
                  {fill(strings.pluginCard.tlpLevel, { level: level.toUpperCase() })}
                </option>
              ))}
            </Select>
          </div>

          {plugin.secrets.length > 0 ? (
            <>
              <h4 className="field-label">{strings.pluginCard.credentials}</h4>
              {plugin.secrets.map((spec) => (
                <SecretRow key={spec.name} plugin={plugin} secretName={spec.name} />
              ))}
            </>
          ) : (
            <p className="mb-4 text-xs text-muted">
              {strings.pluginCard.thisPluginNeedsNoCredentialEnabling}
            </p>
          )}

          <h4 className="field-label mt-4">{strings.pluginCard.limits}</h4>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={strings.pluginCard.timeoutSeconds} htmlFor={`${plugin.name}-timeout`}>
              <Input
                id={`${plugin.name}-timeout`}
                type="number"
                min={5}
                max={900}
                value={timeout_}
                onChange={(event) => setTimeout_(event.target.value)}
              />
            </Field>
            {showsCache ? (
              <Field
                label={strings.pluginCard.cacheLifetimeSeconds}
                htmlFor={`${plugin.name}-cache`}
                hint={strings.pluginCard.n0DisablesTheCacheForThisSourceAnd}
              >
                <Input
                  id={`${plugin.name}-cache`}
                  type="number"
                  min={0}
                  max={2592000}
                  value={cacheTtl}
                  onChange={(event) => setCacheTtl(event.target.value)}
                />
              </Field>
            ) : null}
          </div>

          {optionEntries.length > 0 ? (
            <>
              <h4 className="field-label mt-2">{strings.pluginCard.options}</h4>
              {optionEntries.map(([key, spec]) => {
                const current = options[key] ?? spec.default;
                const inputId = `${plugin.name}-option-${key}`;
                const label = spec.user_overridable
                  ? fill(strings.pluginCard.labelAnalystsMayOverride, { label: spec.label ?? key })
                  : (spec.label ?? key);
                if (spec.type === 'boolean') {
                  return (
                    <label key={key} className="mb-3 flex items-start gap-2">
                      <input
                        id={inputId}
                        type="checkbox"
                        className="mt-0.5 h-4 w-4"
                        checked={Boolean(current)}
                        onChange={(event) =>
                          setOptions((previous) => ({ ...previous, [key]: event.target.checked }))
                        }
                      />
                      <span className="text-sm">{label}</span>
                    </label>
                  );
                }
                if (spec.enum) {
                  return (
                    <Field key={key} label={label} htmlFor={inputId}>
                      <Select
                        id={inputId}
                        value={String(current ?? '')}
                        onChange={(event) =>
                          setOptions((previous) => ({ ...previous, [key]: event.target.value }))
                        }
                      >
                        {spec.enum.map((choice) => (
                          <option key={choice} value={choice}>
                            {choice}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  );
                }
                return (
                  <Field key={key} label={label} htmlFor={inputId}>
                    <Input
                      id={inputId}
                      type={spec.type === 'integer' ? 'number' : 'text'}
                      value={String(current ?? '')}
                      onChange={(event) =>
                        setOptions((previous) => ({
                          ...previous,
                          [key]:
                            spec.type === 'integer'
                              ? Number(event.target.value)
                              : event.target.value,
                        }))
                      }
                    />
                  </Field>
                );
              })}
            </>
          ) : null}

          <div className="mt-2 flex justify-end">
            <Button
              variant="primary"
              loading={patchMutation.isPending}
              onClick={() =>
                patchMutation.mutate({
                  timeout_seconds: Number(timeout_),
                  ...(showsCache ? { cache_ttl_seconds: Number(cacheTtl) } : {}),
                  options,
                })
              }
              icon={<Save className="h-4 w-4" aria-hidden />}
            >
              {strings.pluginCard.saveSettings}
            </Button>
          </div>
        </div>
      ) : null}
    </article>
  );
}
