/** Investigations API (experimental). */

import { useQuery } from '@tanstack/react-query';

import { api, apiDownload, ApiError } from '@/lib/api-client';
import { strings } from '@/lib/i18n';
import type { JobStatus, Tlp } from '@/lib/types';

export type Interaction = 'passive' | 'active' | 'local';
export type Family = 'analyzer' | 'enricher';

export interface Availability {
  enabled: boolean;
  passive: boolean;
  active: boolean;
}

export interface InvestigationSummary {
  id: string;
  parent_id: string | null;
  title: string;
  description: string;
  tlp: Tlp;
  created_by: string;
  created_at: string;
  updated_at: string;
  node_count?: number;
  edge_count?: number;
  graph_count?: number;
  is_owner: boolean;
  /** People and groups the case is shared with; none means private. */
  shared_with: number;
}

export interface InvNode {
  id: string;
  kind: string;
  value: string;
  origin: string;
  x: number | null;
  y: number | null;
  data: Record<string, unknown>;
  flag: string | null;
  note: string;
  props: Record<string, string>;
  created_at: string;
}

export interface InvEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  origin: string;
  job_id: string | null;
}

export interface InvScan {
  id: string;
  node_id: string | null;
  /** Null for a graph enricher, which is not a job. */
  job_id: string | null;
  scanner: string;
  interaction: Interaction;
  status: JobStatus;
  error: string | null;
  flow_run_id: string | null;
  requested_by: string;
  finished: boolean;
  nodes_added: number;
  edges_added: number;
  created_at: string;
}

export interface FlowRun {
  id: string;
  name: string;
  status: 'RUNNING' | 'DONE' | 'STOPPED' | 'FAILED';
  scans_launched: number;
  scans_refused: number;
  message: string | null;
  created_at: string;
}

export interface InvGraph {
  /** Changes with anything the graph shows; sent back to ask only for what is new. */
  version: string;
  investigation: InvestigationSummary;
  graphs: { id: string; title: string; main: boolean }[];
  flow_runs: FlowRun[];
  nodes: InvNode[];
  edges: InvEdge[];
  scans: InvScan[];
}

export interface ScannerOption {
  name: string;
  label: string;
  description: string;
  interaction: Interaction;
  family: Family;
  conditional: boolean;
  available: boolean;
  reason: string | null;
  /** On a selection: how many of its nodes this scanner accepts. */
  nodes?: number;
}

export interface NodeSearchHit {
  investigation_id: string;
  investigation_title: string;
  node_id: string;
  kind: string;
  value: string;
}

export interface PathResult {
  found: boolean;
  nodes: string[];
  edges: string[];
}

export interface NodePatch {
  value?: string;
  kind?: string;
  flag?: string | null;
  note?: string;
  props?: Record<string, string>;
}

export interface Note {
  id: string;
  title: string;
  body: string;
  updated_by: string;
  updated_at: string;
}

export interface Member {
  id: string;
  username: string;
}

export interface MemberGroup {
  id: string;
  name: string;
}

export interface Members {
  owner: string;
  users: Member[];
  groups: MemberGroup[];
}

export interface Turn {
  question: string;
  answer: string;
}

export type ImportFormat = 'txt' | 'csv' | 'json';

export interface ImportEntity {
  ref: string;
  value: string;
  kind: string;
  error?: string | null;
  exists?: boolean;
  note?: string;
  flag?: string | null;
  props?: Record<string, string>;
  x?: number | null;
  y?: number | null;
}

export interface ImportRelation {
  source: string;
  target: string;
  relation: string;
}

export interface FlowStep {
  id: string;
  scanner: string;
  parent: string | null;
}

export interface FlowBody {
  name: string;
  description: string;
  input_kind: string;
  steps: FlowStep[];
}

export interface Flow extends FlowBody {
  id: string;
  created_by: string;
  updated_at: string;
  /** Shipped with the application: runs and copies, never edited. */
  built_in: boolean;
}

export interface FlowScanner {
  name: string;
  label: string;
  description: string;
  interaction: Interaction;
  family: Family;
  kinds: string[];
}

export interface LibraryScanner extends FlowScanner {
  /** Declared on this instance, not shipped with it. */
  declared: boolean;
  /** Why it cannot run now, or null. */
  reason: string | null;
}

export interface FlowPreview {
  input_kind: string;
  nodes: number;
  steps: {
    id: string;
    parent: string | null;
    scanner: string;
    label: string;
    interaction: Interaction;
    kinds: string[];
    available: boolean;
    reason: string | null;
  }[];
}

export interface CaseTask {
  id: string;
  title: string;
  done: boolean;
  created_by: string;
  created_at: string;
  done_by: string | null;
  done_at: string | null;
}

export interface CaseOverview {
  graphs: number;
  nodes: number;
  relations: number;
  notes: number;
  kinds: { kind: string; count: number }[];
  flags: { flag: string; count: number }[];
  scans: Record<string, number>;
  central: { id: string; graph_id: string; kind: string; value: string; links: number }[];
  tasks: CaseTask[];
  activity: { type: string; at: string; by: string; text: string; detail: string }[];
}

export interface KindBody {
  name: string;
  label: string;
  icon: string;
  colour: string;
  fields: string[];
}

export interface CustomKind extends KindBody {
  id: string;
}

export interface TemplateSpec {
  name: string;
  label: string;
  description: string;
  kinds: string[];
  interaction: 'passive' | 'active';
  secrets: { name: string; required: boolean; description: string }[];
  request: {
    method: 'GET' | 'POST';
    url: string;
    headers: Record<string, string>;
    params: Record<string, string>;
    body: string;
    timeout: number;
  };
  response: { expect: 'json' | 'xml' | 'text'; map: Record<string, string> };
  output: { kind: string; relation: string; value: string; is_array: boolean; array_path: string };
  retry: { max_retries: number; backoff_factor: number; retry_on_status: number[] };
}

export interface TemplateBody {
  spec: TemplateSpec;
  enabled: boolean;
  /** Only the ones typed; a stored secret is never sent back to the browser. */
  secrets: Record<string, string>;
}

export interface Template {
  id: string;
  name: string;
  enabled: boolean;
  spec: TemplateSpec;
  secrets_set: string[];
  created_by: string;
  updated_at: string;
}

export interface TemplateTrial {
  status: number | null;
  preview: string;
  results: Record<string, unknown>[];
  total: number;
  error: string | null;
}

export interface Position {
  id: string;
  x: number;
  y: number;
}

const base = '/investigations';
const flows = '/investigation-flows';
const library = '/investigation-library';

export const investigationsApi = {
  availability: () => api.get<Availability>(`${base}/availability`),
  list: () => api.get<InvestigationSummary[]>(base),
  create: (body: { title: string; description: string; tlp: Tlp }) =>
    api.post<InvestigationSummary>(base, body),
  patch: (id: string, body: { title?: string; description?: string }) =>
    api.patch<InvestigationSummary>(`${base}/${id}`, body),
  remove: (id: string) => api.delete<void>(`${base}/${id}`),
  search: (q: string) => api.get<NodeSearchHit[]>(`${base}/search`, { q }),

  /** The graph, or `known` itself when nothing changed since: the page then redraws nothing. */
  graph: async (id: string, known?: InvGraph): Promise<InvGraph> => {
    const answer = await api.get<InvGraph | { version: string; unchanged: true }>(
      `${base}/${id}/graph`,
      known ? { since: known.version } : undefined,
    );
    return 'unchanged' in answer ? (known as InvGraph) : answer;
  },
  overview: (id: string) => api.get<CaseOverview>(`${base}/${id}/overview`),
  addTask: (id: string, title: string) => api.post<CaseTask>(`${base}/${id}/tasks`, { title }),
  patchTask: (id: string, taskId: string, body: { title?: string; done?: boolean }) =>
    api.patch<CaseTask>(`${base}/${id}/tasks/${taskId}`, body),
  removeTask: (id: string, taskId: string) => api.delete<void>(`${base}/${id}/tasks/${taskId}`),
  addGraph: (id: string, title: string) =>
    api.post<InvestigationSummary>(`${base}/${id}/graphs`, { title }),
  addNode: (id: string, body: { value: string; kind?: string | null; x?: number; y?: number }) =>
    api.post<InvNode & { created: boolean }>(`${base}/${id}/nodes`, body),
  patchNode: (id: string, nodeId: string, body: NodePatch) =>
    api.patch<InvNode>(`${base}/${id}/nodes/${nodeId}`, body),
  savePositions: (id: string, positions: Position[]) =>
    api.post<void>(`${base}/${id}/nodes/positions`, { positions }),
  flagNodes: (id: string, nodeIds: string[], flag: string | null) =>
    api.post<void>(`${base}/${id}/nodes/flag`, { node_ids: nodeIds, flag }),
  removeNodes: (id: string, nodeIds: string[]) =>
    api.post<void>(`${base}/${id}/nodes/delete`, { node_ids: nodeIds }),
  mergeNodes: (id: string, keepId: string, nodeIds: string[]) =>
    api.post<void>(`${base}/${id}/nodes/merge`, { keep_id: keepId, node_ids: nodeIds }),
  addEdge: (id: string, body: { source_id: string; target_id: string; relation: string }) =>
    api.post<InvEdge & { created: boolean }>(`${base}/${id}/edges`, body),
  patchEdge: (id: string, edgeId: string, body: { relation: string; reverse: boolean }) =>
    api.patch<InvEdge>(`${base}/${id}/edges/${edgeId}`, body),
  removeEdge: (id: string, edgeId: string) => api.delete<void>(`${base}/${id}/edges/${edgeId}`),
  path: (id: string, source: string, target: string) =>
    api.get<PathResult>(`${base}/${id}/path`, { source, target }),

  /** The scanners a selection accepts; one node or many. */
  scanners: (id: string, nodeIds: string[]) =>
    nodeIds.length === 1
      ? api.get<ScannerOption[]>(`${base}/${id}/nodes/${nodeIds[0]}/scanners`)
      : api.post<ScannerOption[]>(`${base}/${id}/scanners`, { node_ids: nodeIds }),
  scan: (id: string, nodeId: string, scanner: string) =>
    api.post<{ scan_id: string; job_id: string | null; already_running: boolean }>(
      `${base}/${id}/nodes/${nodeId}/scans`,
      { scanner },
    ),
  scanMany: (id: string, nodeIds: string[], scanner: string) =>
    api.post<{ launched: number; refused: number }>(`${base}/${id}/scans`, {
      scanner,
      node_ids: nodeIds,
    }),

  notes: (id: string) => api.get<Note[]>(`${base}/${id}/notes`),
  saveNote: (id: string, noteId: string | null, body: { title: string; body: string }) =>
    noteId
      ? api.put<Note>(`${base}/${id}/notes/${noteId}`, body)
      : api.post<Note>(`${base}/${id}/notes`, body),
  removeNote: (id: string, noteId: string) => api.delete<void>(`${base}/${id}/notes/${noteId}`),
  members: (id: string) => api.get<Members>(`${base}/${id}/members`),
  share: (id: string, username: string) => api.post<Members>(`${base}/${id}/members`, { username }),
  unshare: (id: string, userId: string) => api.delete<Members>(`${base}/${id}/members/${userId}`),
  shareableGroups: () => api.get<MemberGroup[]>(`${base}/sharing/groups`),
  shareGroup: (id: string, groupId: string) =>
    api.post<Members>(`${base}/${id}/groups`, { group_id: groupId }),
  unshareGroup: (id: string, groupId: string) =>
    api.delete<Members>(`${base}/${id}/groups/${groupId}`),
  ask: (id: string, question: string, nodeIds: string[], history: Turn[]) =>
    api.post<{ answer: string }>(`${base}/${id}/ask`, { question, node_ids: nodeIds, history }),
  report: (id: string, filename: string) => apiDownload(`${base}/${id}/report`, filename),

  previewImport: (id: string, format: ImportFormat, content: string) =>
    api.post<{ entities: ImportEntity[]; relations: ImportRelation[] }>(
      `${base}/${id}/import/preview`,
      { format, content },
    ),
  runImport: (id: string, entities: ImportEntity[], relations: ImportRelation[]) =>
    api.post<{ created: number; existing: number; skipped: number; relations: number }>(
      `${base}/${id}/import`,
      { entities, relations },
    ),

  flows: () => api.get<Flow[]>(flows),
  flowScanners: () => api.get<FlowScanner[]>(`${flows}/scanners`),
  saveFlow: (id: string | null, body: FlowBody) =>
    id ? api.put<Flow>(`${flows}/${id}`, body) : api.post<Flow>(flows, body),
  removeFlow: (id: string) => api.delete<void>(`${flows}/${id}`),
  startFlow: (id: string, flowId: string, nodeIds: string[]) =>
    api.post<{ id: string; scans_launched: number; scans_refused: number }>(
      `${base}/${id}/flow-runs`,
      { flow_id: flowId, node_ids: nodeIds },
    ),
  previewFlow: (id: string, flowId: string, nodeIds: string[]) =>
    api.post<FlowPreview>(`${base}/${id}/flow-preview`, { flow_id: flowId, node_ids: nodeIds }),
  stopFlow: (id: string, runId: string) => api.post<void>(`${base}/${id}/flow-runs/${runId}/stop`),

  library: () => api.get<LibraryScanner[]>(`${library}/scanners`),
  templates: () => api.get<Template[]>(`${library}/templates`),
  saveTemplate: (id: string | null, body: TemplateBody) =>
    id
      ? api.put<Template>(`${library}/templates/${id}`, body)
      : api.post<Template>(`${library}/templates`, body),
  removeTemplate: (id: string) => api.delete<void>(`${library}/templates/${id}`),
  testTemplate: (body: {
    spec: TemplateSpec;
    secrets: Record<string, string>;
    template_id: string | null;
    kind: string;
    value: string;
  }) => api.post<TemplateTrial>(`${library}/templates/test`, body),
  kinds: () => api.get<CustomKind[]>(`${library}/kinds`),
  saveKind: (id: string | null, body: KindBody) =>
    id
      ? api.put<CustomKind>(`${library}/kinds/${id}`, body)
      : api.post<CustomKind>(`${library}/kinds`, body),
  removeKind: (id: string) => api.delete<void>(`${library}/kinds/${id}`),
};

export function messageOf(error: unknown): string {
  if (!(error instanceof ApiError)) return strings.common.unexpectedFailure;
  // A refused form says which field, when the server names one.
  const [first] = Array.isArray(error.details)
    ? (error.details as { field?: string; issue?: string }[])
    : [];
  return first?.issue
    ? `${(first.field ?? '').replace(/^body\./, '')}: ${first.issue}`
    : error.message;
}

/** The sidebar entry and the routes depend on this, so it is one shared cache entry. */
export function useInvestigationAvailability() {
  return useQuery({
    queryKey: ['investigations', 'availability'],
    queryFn: investigationsApi.availability,
    staleTime: 60_000,
    retry: false,
  });
}
