/** Admin page where plugin credentials are configured and plugins are enabled.
 *
 * The filter defaults to analyzers because that is the list an operator opens
 * this page for. Connectors and pivots are one click away and marked, so it is
 * always obvious whether a row publishes outside the instance or creates jobs.
 */

import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';

import { PageHeader } from '@/app/AppShell';
import { Badge, Card, ErrorBanner, Input, Select, Skeleton } from '@/components/ui';
import { ApiError } from '@/lib/api-client';
import { fill, strings } from '@/lib/i18n';
import type { PluginType } from '@/lib/types';
import { PluginCard } from '../components/PluginCard';
import { adminApi } from '../api';

const TYPE_LABELS: Record<PluginType, string> = {
  analyzer: strings.common.analyzers,
  connector: strings.pluginCatalogPage.connectorsAndExporters,
  pivot: strings.common.pivots,
};

export function PluginCatalogPage() {
  const [params, setParams] = useSearchParams();
  const search = params.get('search') ?? '';
  const state = params.get('state') ?? '';
  const pluginType = params.get('type') ?? '';

  const query = useQuery({ queryKey: ['admin', 'plugins'], queryFn: () => adminApi.plugins() });

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  const filtered = useMemo(() => {
    const all = query.data ?? [];
    return all.filter((plugin) => {
      if (search) {
        const term = search.toLowerCase();
        const haystack = `${plugin.name} ${plugin.label} ${plugin.description}`.toLowerCase();
        if (!haystack.includes(term)) return false;
      }
      if (pluginType && plugin.plugin_type !== pluginType) return false;
      if (state === 'enabled' && !plugin.enabled) return false;
      if (state === 'disabled' && plugin.enabled) return false;
      if (state === 'needs_key' && plugin.missing_secrets.length === 0) return false;
      if (state === 'unhealthy' && plugin.health_ok !== false) return false;
      return true;
    });
  }, [query.data, search, state, pluginType]);

  const counts = useMemo(() => {
    const all = query.data ?? [];
    return {
      total: all.length,
      enabled: all.filter((plugin) => plugin.enabled).length,
      needsKey: all.filter((plugin) => plugin.missing_secrets.length > 0).length,
      byType: {
        analyzer: all.filter((plugin) => plugin.plugin_type === 'analyzer').length,
        connector: all.filter((plugin) => plugin.plugin_type === 'connector').length,
        pivot: all.filter((plugin) => plugin.plugin_type === 'pivot').length,
      },
    };
  }, [query.data]);

  return (
    <div className="mx-auto max-w-5xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.common.admin, strings.common.pluginsKeys]}
        title={strings.pluginCatalogPage.pluginsAndApiKeys}
        description={strings.pluginCatalogPage.analyzersEnrichAnObservable}
        actions={
          <>
            <Badge tone="success">
              {fill(strings.pluginCatalogPage.enabledEnabled, { enabled: counts.enabled })}
            </Badge>
            <Badge tone="warning">
              {fill(strings.pluginCatalogPage.needskeyNeedAKey, { needsKey: counts.needsKey })}
            </Badge>
            <Badge>{fill(strings.pluginCatalogPage.totalTotal, { total: counts.total })}</Badge>
          </>
        }
      />

      <Card className="mb-4">
        <div className="grid gap-3 p-4 sm:grid-cols-3">
          <div>
            <label className="field-label" htmlFor="plugin-search">
              {strings.pluginCatalogPage.search}
            </label>
            <Input
              id="plugin-search"
              defaultValue={search}
              placeholder={strings.pluginCatalogPage.shodanHashOpencti}
              onChange={(event) => setParam('search', event.target.value.trim())}
            />
          </div>
          <div>
            <label className="field-label" htmlFor="plugin-state">
              {strings.common.state}
            </label>
            <Select
              id="plugin-state"
              value={state}
              onChange={(event) => setParam('state', event.target.value)}
            >
              <option value="">{strings.pluginCatalogPage.allStates}</option>
              <option value="enabled">{strings.common.enabled}</option>
              <option value="disabled">{strings.common.disabled}</option>
              <option value="needs_key">{strings.pluginCatalogPage.missingACredential}</option>
              <option value="unhealthy">{strings.pluginCatalogPage.lastHealthProbeFailed}</option>
            </Select>
          </div>
          <div>
            <label className="field-label" htmlFor="plugin-type">
              {strings.common.type}
            </label>
            <Select
              id="plugin-type"
              value={pluginType}
              onChange={(event) => setParam('type', event.target.value)}
            >
              <option value="">{strings.pluginCatalogPage.allTypes}</option>
              <option value="analyzer">
                {TYPE_LABELS.analyzer} ({counts.byType.analyzer})
              </option>
              <option value="connector">
                {TYPE_LABELS.connector} ({counts.byType.connector})
              </option>
              <option value="pivot">
                {TYPE_LABELS.pivot} ({counts.byType.pivot})
              </option>
            </Select>
          </div>
        </div>
      </Card>

      {query.isLoading ? (
        <div className="space-y-3">
          {Array.from({ length: 5 }).map((_, index) => (
            <Skeleton key={index} className="h-24" />
          ))}
        </div>
      ) : query.error ? (
        <ErrorBanner
          message={
            query.error instanceof ApiError
              ? query.error.message
              : strings.pluginCatalogPage.thePluginsCouldNotBeLoaded
          }
          requestId={query.error instanceof ApiError ? query.error.requestId : undefined}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <div className="space-y-3">
          {filtered.map((plugin) => (
            <PluginCard key={plugin.name} plugin={plugin} />
          ))}
          {filtered.length === 0 ? (
            <Card>
              <p className="text-sm text-muted">
                {strings.pluginCatalogPage.noPluginMatchesTheseFilters}
              </p>
            </Card>
          ) : null}
        </div>
      )}
    </div>
  );
}
