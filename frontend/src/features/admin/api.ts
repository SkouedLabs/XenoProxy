/** Administration API. */

import { api } from '@/lib/api-client';
import type {
  AuditEvent,
  GroupRecord,
  HealthCheckResult,
  Page,
  Playbook,
  Tlp,
  Plugin,
  PluginType,
  Role,
  UserCreated,
  UserDetail,
  XenoReferenceList,
  XenoReferenceLists,
} from '@/lib/types';

export type PluginAlertKind =
  | 'missing_credentials'
  | 'credentials'
  | 'quota'
  | 'failing'
  | 'health_probe';

export interface PluginAlert {
  plugin: string;
  label: string;
  plugin_type: string;
  kind: PluginAlertKind;
  severity: 'critical' | 'warning';
  message: string;
  failures: number;
  runs: number;
  jobs: number;
  last_seen: string | null;
  last_error: string | null;
  last_job_id: string | null;
}

export interface PluginAlerts {
  days: number;
  total: number;
  critical: number;
  items: PluginAlert[];
}

export interface UsageShare {
  key: string;
  count: number;
  share: number;
}

export interface UsageStats {
  period: { since: string; until: string; granularity: 'hour' | 'day' };
  totals: {
    jobs: number;
    files: number;
    observables: number;
    analyzer_runs: number;
    cache_hits: number;
    cache_ratio: number;
  };
  by_type: UsageShare[];
  by_origin: UsageShare[];
  by_verdict: UsageShare[];
  by_user: { user_id: string | null; name: string; jobs: number; files: number; share: number }[];
  providers: {
    plugin: string;
    plugin_type: string;
    runs: number;
    cache_hits: number;
    cache_ratio: number;
    failures: number;
  }[];
  timeline: { bucket: string; jobs: number; verdicts: Record<string, number> }[];
}

export interface UserPayload {
  username: string;
  display_name?: string | null;
  email?: string | null;
  role: Role;
  group_ids: string[];
  /** Left out, a strong password is generated and returned once. */
  password?: string | null;
}

export interface GroupPayload {
  name: string;
  description: string;
  is_default: boolean;
  require_mfa: boolean;
  external_names: string[];
  grants_admin: boolean;
}

export interface PluginConfigPatch {
  enabled?: boolean;
  timeout_seconds?: number;
  cache_ttl_seconds?: number;
  options?: Record<string, unknown>;
  /** A level, or "default" to return to the plugin's declared one. */
  tlp?: Tlp | 'default';
}

export interface PlaybookPayload {
  name: string;
  description: string;
  observable_types: string[];
  analyzers: string[];
  connectors: string[];
  pivots: string[];
  tlp: Tlp;
  enabled: boolean;
}

export const adminApi = {
  /** The Xeno-Score reference lists (Tranco, NSRL) and the files waiting to import. */
  xenoScoreLists: () => api.get<XenoReferenceLists>('/admin/xeno-score/lists'),
  /** Starts the import in the background; follow it with `xenoScoreLists`. */
  importXenoScoreList: (id: XenoReferenceList['id'], body: { file: string; top_n?: number }) =>
    api.post<XenoReferenceLists & { started: boolean }>(
      `/admin/xeno-score/lists/${id}/import`,
      body,
    ),
  /** The entry an observable matches on a reference list, for the score preview. */
  xenoScoreListMatch: (id: XenoReferenceList['id'], value: string, kind: string) =>
    api.get<{ matched: string | null }>('/admin/xeno-score/lists/match', {
      list_id: id,
      value,
      kind,
    }),
  clearXenoScoreList: (id: XenoReferenceList['id']) =>
    api.delete<XenoReferenceLists>(`/admin/xeno-score/lists/${id}`),
  /** Every plugin, or only those of one type. */
  plugins: (pluginType?: PluginType) =>
    api.get<Plugin[]>('/admin/plugins', pluginType ? { plugin_type: pluginType } : undefined),
  patchPlugin: (name: string, patch: PluginConfigPatch) =>
    api.patch<Plugin>(`/admin/plugins/${name}`, patch),
  healthcheck: (name: string) => api.post<HealthCheckResult>(`/admin/plugins/${name}/healthcheck`),
  setSecret: (name: string, secret: string, value: string) =>
    api.put<{ message: string; details: { hint?: string } }>(
      `/admin/plugins/${name}/secrets/${secret}`,
      { value },
    ),
  deleteSecret: (name: string, secret: string) =>
    api.delete<{ message: string }>(`/admin/plugins/${name}/secrets/${secret}`),

  playbooks: () => api.get<Playbook[]>('/playbooks'),
  createPlaybook: (payload: PlaybookPayload) => api.post<Playbook>('/admin/playbooks', payload),
  updatePlaybook: (id: string, payload: PlaybookPayload) =>
    api.put<Playbook>(`/admin/playbooks/${id}`, payload),
  deletePlaybook: (id: string) => api.delete<{ message: string }>(`/admin/playbooks/${id}`),

  // --- accounts ---
  users: () => api.get<UserDetail[]>('/admin/users'),
  createUser: (payload: UserPayload) => api.post<UserCreated>('/admin/users', payload),
  updateUser: (
    id: string,
    patch: Partial<Pick<UserPayload, 'display_name' | 'email' | 'role'>> & {
      is_active?: boolean;
    },
  ) => api.patch<UserDetail>(`/admin/users/${id}`, patch),
  setUserGroups: (id: string, groupIds: string[]) =>
    api.put<UserDetail>(`/admin/users/${id}/groups`, { group_ids: groupIds }),
  resetUserPassword: (id: string) => api.post<UserCreated>(`/admin/users/${id}/reset-password`),
  clearUserMfa: (id: string) => api.post<{ message: string }>(`/admin/users/${id}/clear-mfa`),
  deleteUser: (id: string) => api.delete<{ message: string }>(`/admin/users/${id}`),

  // --- groups ---
  groups: () => api.get<GroupRecord[]>('/admin/groups'),
  createGroup: (payload: GroupPayload) => api.post<GroupRecord>('/admin/groups', payload),
  updateGroup: (id: string, payload: GroupPayload) =>
    api.put<GroupRecord>(`/admin/groups/${id}`, payload),
  deleteGroup: (id: string) => api.delete<{ message: string }>(`/admin/groups/${id}`),
  /** What a sign-in reporting these provider groups would resolve to. */

  pluginAlerts: (days: number) => api.get<PluginAlerts>('/admin/plugin-alerts', { days }),
  usage: (since: string, until: string) =>
    api.get<UsageStats>('/admin/usage', { since, until }),
  audit: (page: number, pageSize: number, action?: string) =>
    api.get<Page<AuditEvent>>('/admin/audit', {
      page,
      page_size: pageSize,
      ...(action ? { action } : {}),
    }),
  verifyAudit: () =>
    api.get<{ message: string; details: { valid: boolean; checked: number } }>(
      '/admin/audit/verify',
    ),
};
