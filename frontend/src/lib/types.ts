/** Types mirroring the API contract. */

export type ObservableType =
  | 'ip'
  | 'domain'
  | 'url'
  | 'hash'
  | 'file'
  | 'phone'
  | 'crypto'
  | 'generic';
export type JobStatus = 'PENDING' | 'RUNNING' | 'SUCCESS' | 'PARTIAL_FAILURE' | 'FAILED' | 'KILLED';
export type ReportStatus = 'PENDING' | 'RUNNING' | 'SUCCESS' | 'FAILED' | 'SKIPPED' | 'KILLED';
/** Where a plugin sits in the job lifecycle. */
export type PluginType = 'analyzer' | 'connector' | 'pivot';
export type Verdict = 'unknown' | 'clean' | 'suspicious' | 'malicious';
/** Traffic Light Protocol v2.0, as the API serialises it. */
export type Tlp = 'clear' | 'green' | 'amber' | 'red';
export type ScanMode = 'reuse_recent' | 'force_new';
export type Role = 'analyst' | 'admin';
export type AuthSource = 'local' | 'oidc' | 'ldap' | 'proxy';

export interface CurrentUser {
  id: string;
  username: string;
  email: string | null;
  display_name: string | null;
  role: Role;
  auth_source: AuthSource;
  must_change_password: boolean;
  mfa_enabled: boolean;
  mfa_required: boolean;
  mfa_requirement_reason: string | null;
  groups: string[];
  permissions: string[];
  default_playbook: string | null;
  /** True while the sign-in legal notice has to be accepted before anything else. */
  legal_notice_pending: boolean;
  /** When the session ends whatever the activity; null for an API key. */
  session_expires_at: string | null;
  /** How long the session survives without a request; null for an API key. */
  session_idle_seconds: number | null;
  /** The last sign-in from an address or browser not seen before, administrators only. */
  new_sign_in: NewSignIn | null;
}

export interface NewSignIn {
  id: number;
  occurred_at: string;
  ip_address: string | null;
  user_agent: string | null;
}

export type LegalTone = 'info' | 'warning' | 'danger';

/** The sign-in notice, as the signed-in analyst reads it. */
export interface LegalNotice {
  enabled: boolean;
  title: string;
  body: string;
  version: string;
  pending: boolean;
}

export interface LegalBanner {
  enabled: boolean;
  tone: LegalTone;
  text: string;
}

export interface LegalBanners {
  scan_banner: LegalBanner;
  public_banner: LegalBanner;
}

/**
 * The outcome of the first sign-in step.
 *
 * An account with an authenticator gets no session here: the challenge token
 * has to be posted back with a code, and `user` is null until it is.
 */
export interface LoginResult {
  mfa_required: boolean;
  challenge_token: string | null;
  user: CurrentUser | null;
}

export interface MfaStatus {
  enabled: boolean;
  required: boolean;
  requirement_reason: string | null;
  confirmed_at: string | null;
  recovery_codes_remaining: number;
}

export interface MfaEnrolment {
  secret: string;
  otpauth_uri: string;
}

export interface AuthMethods {
  local_enabled: boolean;
  oidc_enabled: boolean;
  oidc_label: string;
  proxy_enabled: boolean;
  public_submission?: boolean;
}

/** One engine's opinion inside a source that runs several of them. */
export interface Detection {
  engine: string;
  category: 'malicious' | 'suspicious';
  result: string | null;
}

export interface PluginSummaryData {
  verdict: Verdict;
  score: number | null;
  tags: string[];
  open_ports: number[];
  country: string | null;
  asn: string | null;
  organisation: string | null;
  hostnames: string[];
  /** What this source saw running: "nginx 1.24", "OpenSSH 9.6". */
  technologies?: string[];
  cves: string[];
  detection_ratio: string | null;
  /** The engines that flagged it. Empty for a single-opinion source. */
  detections?: Detection[];
  headline: string | null;
  /** A page capture the source took, fetched back through the API. */
  screenshot_url?: string | null;
  links: { label: string; url: string }[];
  extra: Record<string, unknown>;
}

export interface DerivedObservable {
  value: string;
  reason: string;
}

export interface PluginReport {
  id: string;
  plugin_name: string;
  plugin_type: PluginType;
  status: ReportStatus;
  summary_data: Partial<PluginSummaryData>;
  errors: string | null;
  execution_time_ms: number | null;
  from_cache: boolean;
  /** How the requests left: a proxy profile name, "direct", "network proxy", "mixed" or "cache".
   * Null when the plugin made no request, or for a report written before this was recorded. */
  route?: string | null;
  /** Observables a pivot derived, and the child jobs they produced. */
  derived_observables: DerivedObservable[];
  spawned_job_ids: string[];
  created_at: string;
  finished_at: string | null;
}

export interface PluginReportDetail extends PluginReport {
  raw_output: Record<string, unknown> | null;
}

export type JobOrigin = 'ui' | 'api' | 'assistant' | 'mcp' | 'pivot' | 'public';

export interface JobSummary {
  /** Compact Xeno-Score; absent when the score is off or hidden from results. */
  xeno_score?: { score: number | null; band: Verdict; scale: number } | null;
  id: string;
  observable_value: string;
  observable_type: ObservableType;
  status: JobStatus;
  verdict: Verdict;
  tags: string[];
  playbook_name: string | null;
  requested_by_name: string;
  /** Which entry point submitted it: the interface, a token, the assistant, MCP, or a pivot. */
  origin: JobOrigin;
  /** Public submissions only: the address the request came from. */
  submitter_ip?: string | null;
  /** Set when the job was submitted as a file; the observable is then its digest. */
  file_name?: string | null;
  created_at: string;
  finished_at: string | null;
  analyzer_count: number;
  tlp: Tlp;
  /** Set when a pivot derived this job from another one. */
  parent_job_id: string | null;
  pivot_name: string | null;
  depth: number;
}

export type InspectionSeverity = 'info' | 'notice' | 'warning' | 'alert';

export interface InspectionFinding {
  severity: InspectionSeverity;
  code: string;
  message: string;
  /** Set when the finding comes from a file inside an archive. */
  member?: string;
}

export interface InspectionMember {
  name: string;
  size?: number;
  sha256?: string;
  kind?: string | null;
  verdict?: 'clean' | 'suspicious' | 'unknown';
  findings?: InspectionFinding[];
  /** Why the member was not read: password-protected, too large, member cap. */
  skipped?: string;
}

export interface Inspection {
  version: number;
  verdict: 'clean' | 'suspicious' | 'unknown';
  findings: InspectionFinding[];
  members: InspectionMember[];
  inspected_at: string;
}

/** What was recorded about a submitted file. */
export interface SampleRecord {
  sha256: string;
  sha1: string;
  md5: string;
  size: number;
  kind: string;
  mime: string;
  entropy: number;
  extension: string;
  extension_mismatch: boolean;
  details: { inspection?: Inspection; pe?: Record<string, unknown> };
  first_name: string;
  first_submitted_by: string;
  submission_count: number;
  first_submitted_at: string;
  last_submitted_at: string;
}

export interface XenoScoreContribution {
  plugin: string;
  verdict: Verdict;
  weight: number;
  points: number;
}

export interface XenoScoreSourceExplanation {
  plugin: string;
  status: string;
  verdict: Verdict | null;
  counted: boolean;
  reason: string;
  observed_at: string | null;
  observed_from: string | null;
  age_days: number | null;
  /** Reliability for this observable type before decay, 0-1. */
  initial_weight: number;
  half_life_days: number | null;
  decay_factor: number;
  /** Reliability after decay, 0-1. */
  final_weight: number;
  strength: number;
  term: number;
  /** Share of the raw malicious score this source produced, 0-100. */
  points: number;
}

export interface XenoScoreVeto {
  kind: 'hard_block' | 'allowlist' | 'refexposer_override' | 'external_list';
  forced_to: number;
  matched: string | null;
  label: string | null;
  note: string | null;
  applied: boolean;
  reason: string;
}

export interface XenoScoreConfidence {
  percent: number;
  answered_weight: number;
  expected_weight: number;
  answered_sources: number;
  expected_sources: number;
  not_answered: string[];
}

export interface XenoScoreExplanation {
  formula: string;
  parameters: Record<string, unknown>;
  sources: XenoScoreSourceExplanation[];
  vetoes: XenoScoreVeto[];
  confidence: XenoScoreConfidence;
  audit_trail: string[];
  verdict_note: string;
}

/** The two-dimensional Xeno-Score: a malicious score and a confidence, with its working. */
export interface XenoScore {
  /** Same number as `malicious_score`. */
  score: number | null;
  malicious_score?: number | null;
  raw_malicious_score?: number | null;
  confidence_score?: number;
  band: Verdict;
  scale: number;
  enabled: boolean;
  method: string;
  alpha: boolean;
  min_sources: number;
  thresholds: { suspicious_from: number; malicious_from: number } | null;
  sources_scored: number;
  sources_considered: number;
  contributions: XenoScoreContribution[];
  unscored: string[];
  /** Analyzers given a reliability of 0: they answered but do not count. */
  excluded: string[];
  explanation?: XenoScoreExplanation | null;
}

export interface XenoScoreListEntry {
  value: string;
  match: 'exact' | 'subdomains';
  label: string;
  note: string;
}

/** The `xeno_score` settings section. */
export interface XenoScoreSettings {
  enabled: boolean;
  show_in_results: boolean;
  show_in_exports: boolean;
  /** Initial reliability per analyzer, in percent. */
  reliability: Record<string, number>;
  /** Per observable type overrides of `reliability`. */
  reliability_by_type: Record<string, Record<string, number>>;
  default_reliability: number;
  strength_suspicious: number;
  strength_malicious: number;
  /** Days per observable type; null means the age never decays a source. */
  half_life_days: Record<string, number | null>;
  min_sources: number;
  suspicious_from: number;
  malicious_from: number;
  apply_refexposer_veto: boolean;
  /** Force to 0 an observable on the imported Tranco list (domains and URLs). */
  tranco_veto: boolean;
  /** Force to 0 a file or hash on the imported NSRL list. */
  nsrl_veto: boolean;
  allowlist: XenoScoreListEntry[];
  hardlist: XenoScoreListEntry[];
}

export interface XenoReferenceList {
  id: 'tranco' | 'nsrl';
  label: string;
  kinds: string[];
  note: string;
  loaded: boolean;
  entries: number;
  source: string | null;
  imported_at: string | null;
  top_n: number | null;
  /** An import of this list is running in the background. */
  importing: boolean;
  /** Why the last background import failed, if it did. */
  last_error: string | null;
}

export interface XenoReferenceLists {
  lists: XenoReferenceList[];
  /** Files waiting in the import folder on the server. */
  import_files: string[];
}

export interface JobDetail extends JobSummary {
  sample?: SampleRecord | null;
  /** Null when the administrator hides the score from results. */
  xeno_score?: XenoScore | null;
  /** Present when the job was submitted as a file rather than a value. */
  file_name: string | null;
  file_size: number | null;
  /** Public submissions only: the browser's user agent when the request was sent. */
  submitter_user_agent?: string | null;
  requested_analyzers: string[];
  requested_connectors: string[];
  requested_pivots: string[];
  force_rescan: boolean;
  proxy_profiles?: string[];
  summary: {
    tags?: string[];
    open_ports?: number[];
    cves?: string[];
    hostnames?: string[];
    /** What the sources saw running there: "nginx 1.24", "OpenSSH 9.6". */
    technologies?: string[];
    countries?: string[];
    organisations?: string[];
    asns?: string[];
    detection_ratios?: Record<string, string>;
    scores?: Record<string, number>;
    analyzers_succeeded?: number;
    analyzers_failed?: number;
    analyzers_skipped?: number;
    analyzers_from_cache?: number;
    connectors_succeeded?: number;
    connectors_failed?: number;
    connectors_skipped?: number;
    pivots_succeeded?: number;
    pivots_failed?: number;
    pivots_skipped?: number;
    spawned_job_ids?: string[];
    skipped_plugins?: { name: string; type: PluginType; reason: string }[];
  };
  started_at: string | null;
  reports: PluginReport[];
}

export interface ObservablePreview {
  value: string;
  type: ObservableType;
  hash_algorithm: string | null;
  is_private: boolean;
  refanged: boolean;
  tlp: Tlp;
  default_scan_mode: ScanMode;
  compatible_analyzers: string[];
  compatible_connectors: string[];
  compatible_pivots: string[];
  compatible_playbooks: string[];
  unavailable_analyzers: { name: string; type: PluginType; reason: string }[];
  unavailable_plugins: { name: string; type: PluginType; reason: string }[];
  auto_select: boolean;
  /** The proxy profiles a scan may be forced through: names only. */
  proxy_profiles: { name: string; red_approved: boolean }[];
}

/** Who serves a plugin, and what configuring it requires. */
export interface ProviderInfo {
  name: string;
  url: string;
  /** The endpoint XenoProxy calls. Read-only: it is not a setting. */
  api_base_url: string;
  credential_url: string;
  free_tier: string;
  rate_limit: string;
  notes: string;
  /** The operator runs the service, so the address is theirs to give. */
  self_hosted: boolean;
  /** What to pick on the credential page; the link itself stays a bare URL. */
  credential_hint?: string;
}

export interface SecretSpec {
  name: string;
  label: string;
  required: boolean;
  help_text: string;
  /** What the value looks like, used as the input's placeholder. */
  placeholder: string;
  /** An analyst may set this one for themselves, in Settings. */
  user_overridable: boolean;
}

export interface OptionSpec {
  type?: string;
  default?: unknown;
  label?: string;
  enum?: string[];
  user_overridable?: boolean;
  hidden?: boolean;
}

export interface Plugin {
  name: string;
  label: string;
  description: string;
  plugin_type: PluginType;
  supported_types: ObservableType[];
  secrets: SecretSpec[];
  options_schema: Record<string, OptionSpec>;
  documentation_url: string;
  free_tier: boolean;
  requires_network: boolean;
  /** How the Investigations graph can use it (experimental). */
  investigation?: {
    role: 'scanner' | 'connector' | 'pivot' | 'file_only';
    interaction: 'passive' | 'active' | 'local' | null;
    reason: string;
    conditional: boolean;
  };
  /** "alpha": verified against mocks only, not yet against the live provider. */
  maturity?: 'stable' | 'alpha';
  provider: ProviderInfo;
  is_custom: boolean;
  plugin_version: string;
  /** What the plugin declares. */
  max_tlp: Tlp;
  /** An administrator's own level, or null when the declaration applies. */
  tlp_override?: Tlp | null;
  /** The level it actually runs under. */
  effective_tlp: Tlp;
  /** Connector and pivot declarations; absent on an analyzer. */
  run_on_verdicts?: Verdict[];
  run_on_partial_failure?: boolean | null;
  child_playbook?: string | null;
  max_children?: number | null;
  enabled: boolean;
  configured: boolean;
  missing_secrets: string[];
  secret_hints: Record<string, string>;
  options: Record<string, unknown>;
  timeout_seconds: number;
  cache_ttl_seconds: number;
  health_ok?: boolean | null;
  health_detail?: string | null;
  health_checked_at?: string | null;
  updated_at: string | null;
  updated_by: string | null;
}

export interface PluginManifest {
  name: string;
  version: string;
  api_version: number;
  entrypoint: string;
  label: string;
  description: string;
  author: string;
  homepage: string;
}

export interface InstalledPlugin {
  name: string;
  loaded: boolean;
  error: string | null;
  plugin_name: string | null;
  manifest: PluginManifest | null;
  plugin?: Plugin;
}

export interface PluginState {
  enabled: boolean;
  upload_enabled: boolean;
  directory: string;
  max_archive_bytes: number;
  plugins: InstalledPlugin[];
}

export interface Playbook {
  id: string;
  name: string;
  description: string;
  observable_types: ObservableType[];
  analyzers: string[];
  connectors: string[];
  pivots: string[];
  /** The level a scan starts at when it runs this playbook. */
  tlp: Tlp;
  is_builtin: boolean;
  enabled: boolean;
  updated_at: string;
}

export interface GroupRecord {
  id: string;
  name: string;
  description: string;
  is_default: boolean;
  require_mfa: boolean;
  /** Names this group answers to in the identity provider or the directory. */
  external_names: string[];
  grants_admin: boolean;
  /** The provider that last signed somebody in through this group. */
  matched_source: string | null;
  matched_at: string | null;
  member_count: number;
  members: string[];
  created_at: string;
}

export interface UserDetail {
  id: string;
  username: string;
  email: string | null;
  display_name: string | null;
  role: Role;
  auth_source: AuthSource;
  is_active: boolean;
  must_change_password: boolean;
  mfa_enabled: boolean;
  groups: string[];
  group_ids: string[];
  created_at: string;
  last_login_at: string | null;
}

/** Returned once, on creation or on a reset: the password is never shown again. */
export interface UserCreated extends UserDetail {
  initial_password: string;
}

export interface UserRecord {
  id: string;
  username: string;
  email: string | null;
  display_name: string | null;
  role: Role;
  auth_source: AuthSource;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuditEvent {
  seq: number;
  occurred_at: string;
  action: string;
  outcome: string;
  actor: string;
  target: string | null;
  ip_address: string | null;
  request_id: string | null;
  details: Record<string, unknown>;
}

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked: boolean;
}

export interface UserSession {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  ip_address: string | null;
  user_agent: string | null;
  current: boolean;
}

export interface ApiKeyCreated extends ApiKey {
  token: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface JobStats {
  jobs_by_verdict: Record<string, number>;
  jobs_by_status: Record<string, number>;
  reports_total: number;
  reports_from_cache: number;
  cache_hit_ratio: number;
}

/** What this analyst may configure for themselves, and what they already have. */
export interface MyPluginConfig {
  overridable: Record<
    string,
    { label: string; plugin_type: PluginType; options: string[]; secrets: string[] }
  >;
  options: Record<string, Record<string, unknown>>;
  secret_hints: Record<string, Record<string, string>>;
}

export interface HealthCheckResult {
  plugin_name: string;
  healthy: boolean;
  detail: string;
  checked_at: string;
}

// --- Instance settings -------------------------------------------------------

export type SettingType = 'boolean' | 'integer' | 'string' | 'choice';

/** One scalar switch or threshold, with its declaration. */
export interface SettingSpec {
  key: string;
  label: string;
  help_text: string;
  type: SettingType;
  default: unknown;
  section: string;
  choices: string[];
  minimum: number | null;
  maximum: number | null;
  value: unknown;
  managed_by_environment: boolean;
  environment_variable: string | null;
  updated_at: string | null;
  updated_by: string | null;
}

/** A JSON Schema property, as the backend derives it from the section model. */
export interface SchemaProperty {
  type?: string;
  title?: string;
  description?: string;
  default?: unknown;
  enum?: string[];
  anyOf?: { type?: string; enum?: string[] }[];
  items?: { type?: string };
  minimum?: number;
  maximum?: number;
  maxLength?: number;
}

export interface SectionSchema {
  title?: string;
  description?: string;
  properties: Record<string, SchemaProperty>;
  required?: string[];
}

/** A section's stored values. Sealed fields read as '' plus `<field>_set`. */
export type SectionValues = Record<string, unknown>;

export interface SettingsDocument {
  settings: SettingSpec[];
  scalar_sections: string[];
  sections: Record<string, SectionValues>;
  section_schemas: Record<string, SectionSchema>;
  managed_by_environment: Record<string, string[]>;
  outbound_route: string;
  assistant_default_prompt: string;
  tlp_levels: { value: string; description: string }[];
  scan_modes: { value: string; description: string }[];
}

export interface ProbeResult {
  ok: boolean;
  detail: string;
  elapsed_ms: number;
  route?: string;
  status?: number;
  models?: string[];
  found?: Record<string, unknown> | null;
}

// --- Assistant ---------------------------------------------------------------

export interface AssistantStatus {
  available: boolean;
  reason: string;
  enabled: boolean;
  configured: boolean;
  model: string;
  provider: 'ollama' | 'openai';
  agent_enabled: boolean;
  allow_writes: boolean;
  max_steps: number;
  effective_parameters: Record<string, unknown>;
}

export interface AgentStep {
  step: number;
  tool: string;
  arguments: Record<string, unknown>;
  ok: boolean;
  result: unknown;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  steps: AgentStep[];
  created_at: string;
}

/** One observable a conversation's tools actually returned. */
export interface TouchedObservable {
  value: string;
  type?: string;
  verdict?: string;
  status?: string;
  job_id?: string;
  /** Xeno-Score as text, with its band; absent when hidden or not scored. */
  score?: string;
  band?: string;
}

export interface Conversation {
  id: string;
  title: string;
  job_id: string | null;
  created_at: string;
  updated_at: string;
  messages?: ChatMessage[];
  /** Present when the conversation is read in full. */
  observables?: TouchedObservable[];
}

/** A saved connection to an inference server. Secrets are never returned. */
export interface AssistantProfile {
  id: string;
  name: string;
  provider: 'ollama' | 'openai';
  base_url: string;
  model: string;
  timeout: number;
  temperature: number;
  top_p: number;
  max_tokens: number;
  context_tokens: number;
  is_active: boolean;
  api_key_set: boolean;
  header_names: string[];
  updated_at: string | null;
  updated_by: string | null;
}

export interface AssistantProfileWrite {
  name: string;
  provider: 'ollama' | 'openai';
  base_url: string;
  model: string;
  timeout: number;
  temperature: number;
  top_p: number;
  max_tokens: number;
  context_tokens: number;
  /** Empty keeps the stored key, so the browser never has to hold it. */
  api_key: string;
  headers?: Record<string, string>;
}

export interface YaraSource {
  id: string;
  label: string;
  description: string;
  homepage: string;
  licence: string;
  url: string;
  pulled: boolean;
  enabled: boolean;
  pulled_at: string | null;
  archive_sha256: string | null;
  files: number;
  rejected: string[];
}

export interface YaraOverview {
  directory: string;
  custom_directory: string;
  custom_files: number;
  pull_enabled: boolean;
  status: { source?: string; state?: string; error?: string; files?: number; compiled?: number };
  sources: YaraSource[];
}

export type RefexposerVerdict = 'unknown' | 'clean' | 'suspicious' | 'malicious';

export interface RefexposerAvailable {
  id: string;
  name: string;
  category: string | null;
  rows: number | null;
  description: string;
  watched: boolean;
}

export interface RefexposerWatched {
  id: string;
  name: string;
  verdict: RefexposerVerdict;
  /** With the clean verdict: a match lifts a malicious job verdict to clean. */
  whitelist: boolean;
  /** Fixed tag added to the job and to the analyzer node on a match; empty for none. */
  tag?: string;
  /** Columns whose values become tags (or flags for yes/no columns) on a match. */
  tag_columns: string[];
  /** null when the instance could not be queried. */
  available: boolean | null;
}

export interface RefexposerColumn {
  name: string;
  type: string;
}

export interface RefexposerOverview {
  enabled: boolean;
  base_url: string;
  watchlist: RefexposerWatched[];
  available: RefexposerAvailable[];
  error: string | null;
}

/** One compiled indicator of compromise. */
export interface IocItem {
  type: 'ip' | 'domain' | 'url' | 'hash';
  value: string;
  verdict: Verdict;
  score: number | null;
  origin: 'observable' | 'related' | 'score' | 'sandbox';
  sources: string[];
  job_ids: string[];
  tags: string[];
  first_seen: string | null;
  last_seen: string | null;
}

export interface IocList {
  generated_at: string;
  total: number;
  by_type: Record<string, number>;
  offset: number;
  limit: number;
  next_offset: number | null;
  items: IocItem[];
}

export interface JobIocs {
  job_id: string;
  tlp: Tlp;
  withheld: boolean;
  items: IocItem[];
}
