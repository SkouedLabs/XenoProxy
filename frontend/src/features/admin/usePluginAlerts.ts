/** Plugin alerts, shared by the admin page and the sidebar badge so they use one cache entry. */

import { useQuery } from '@tanstack/react-query';

import { adminApi } from './api';

export const DEFAULT_ALERT_DAYS = 7;
const REFRESH_MS = 5 * 60_000;

export function usePluginAlerts(enabled: boolean, days: number = DEFAULT_ALERT_DAYS) {
  return useQuery({
    queryKey: ['admin', 'plugin-alerts', days],
    queryFn: () => adminApi.pluginAlerts(days),
    enabled,
    refetchInterval: REFRESH_MS,
    // A failed read must not turn into a red badge: the sidebar only shows what it knows.
    retry: false,
  });
}
