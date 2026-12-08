// Wire types shared with the Rust handlers (see docs/API_CONTRACTS.md).
// Timestamps are Unix seconds; money is integer nano-USD; prices are
// integer micro-USD per one million tokens.

export type NetworkScope = 'loopback' | 'private' | 'public'
export type Role = 'admin' | 'user'
export type UserStatus = 'active' | 'disabled'
export type KeyScope = 'inference' | 'mcp'

export interface ErrorBody {
  error: { code: string; message: string; scope?: string; period?: string }
}

// Authentication

export interface AuthStatus {
  setup_required: boolean
  local_login: 'enabled' | 'admin_only' | 'disabled'
  oidc_enabled: boolean
  oidc_display_name: string
  pq_tls_active: boolean
  pq_preferred_group: string | null
}

export interface UserSummary {
  id: string
  login: string
  email: string | null
  display_name: string
  role: Role
  status: UserStatus
  policy_id: string
  auth_method: 'local' | 'oidc' | 'setup'
  created_at: number
  last_login_at: number | null
}

export interface SessionResponse {
  user: UserSummary
  csrf_token: string
}

export interface SetupRequest {
  setup_token: string
  login: string
  display_name: string
  email?: string
  password: string
}

export interface Policy {
  id: string
  name: string
  description?: string
  is_default?: boolean
  model_patterns: string[]
  max_api_keys: number
  api_key_max_ttl_secs: number | null
  rpm_limit: number | null
  tpm_limit: number | null
  max_concurrency: number | null
  max_output_tokens: number | null
  daily_budget_nusd: number | null
  monthly_budget_nusd: number | null
  mcp_enabled: boolean
  created_at?: number
  updated_at?: number
}

export interface MeResponse {
  user: UserSummary
  policy: Policy
  csrf_token: string
}

// API keys

export interface ApiKeySummary {
  id: string
  name: string
  display_hint: string
  scopes: KeyScope[]
  model_patterns: string[]
  mcp_servers: string[]
  rpm_limit: number | null
  tpm_limit: number | null
  daily_budget_nusd: number | null
  monthly_budget_nusd: number | null
  expires_at: number | null
  last_used_at: number | null
  revoked_at: number | null
  created_at: number
}

export interface CreateKeyRequest {
  name: string
  scopes?: KeyScope[]
  model_patterns?: string[]
  mcp_servers?: string[]
  rpm_limit?: number | null
  tpm_limit?: number | null
  daily_budget_nusd?: number | null
  monthly_budget_nusd?: number | null
  ttl_secs?: number | null
}

export interface CreatedKey {
  key: ApiKeySummary
  plaintext_key: string
  previous_key_id?: string
}

// Usage

export interface BudgetWindow {
  window_start: number
  limit_nusd: number | null
  spent_nusd: number
  reserved_nusd: number
}

export interface UsageTotals {
  requests: number
  failed_requests: number
  input_tokens: number
  output_tokens: number
  cache_read_tokens: number
  cache_write_tokens: number
  cost_nusd: number
}

export interface DailyUsage {
  day: string
  requests: number
  failed_requests: number
  input_tokens: number
  output_tokens: number
  cost_nusd: number
}

export interface ModelUsage {
  model_name: string
  requests: number
  input_tokens: number
  output_tokens: number
  cost_nusd: number
}

export interface UserUsage extends Omit<ModelUsage, 'model_name'> {
  user_id: string
  login: string
  display_name: string
}

export interface PortalUsage {
  budgets: { daily: BudgetWindow; monthly: BudgetWindow }
  totals: UsageTotals
  daily: DailyUsage[]
  by_model: ModelUsage[]
}

export interface AdminUsageSummary {
  totals: UsageTotals
  daily: DailyUsage[]
  by_model: ModelUsage[]
  by_user: UserUsage[]
  by_backend: BackendUsageBreakdown[]
}

export interface BackendUsageBreakdown {
  backend_id: string
  backend_name: string
  is_local: boolean
  requests: number
  failed_requests: number
  input_tokens: number
  output_tokens: number
  cost_nusd: number
  avg_tokens_per_sec: number | null
  avg_latency_ms: number | null
  in_flight: number
  live_tokens_per_sec: number
}

export type UsageEventStatus = 'pending' | 'completed' | 'failed' | 'cancelled' | 'orphaned'

export interface UsageEvent {
  id: string
  request_id: string
  user_id: string
  api_key_id: string | null
  model_name: string
  backend_id: string | null
  upstream_model: string | null
  endpoint: string
  status: UsageEventStatus
  input_tokens: number
  output_tokens: number
  cache_read_tokens: number
  cache_write_tokens: number
  reasoning_tokens: number
  usage_estimated: boolean
  cost_nusd: number
  error_code: string | null
  latency_ms: number | null
  created_at: number
  settled_at: number | null
}

export interface Page<T> {
  items: T[]
  next_before_id: string | null
}

// Models and tools for the current user

export type ModelKind = 'chat' | 'completion' | 'embedding'

export interface PriceTier {
  min_input_tokens: number
  input_micro_usd_per_mtok: number
  output_micro_usd_per_mtok: number
  cache_read_micro_usd_per_mtok: number
  cache_write_micro_usd_per_mtok: number
}

export interface CatalogModel {
  id: string
  name: string
  display_name: string
  description: string
  kind: ModelKind
  capabilities: string[]
  context_window: number | null
  max_output_tokens: number | null
  is_local: boolean
  loaded: boolean
  available: boolean
  pricing: { tiers: PriceTier[] }
}

export interface ToolDescriptor {
  qualified_name: string
  server_id: string
  server_slug: string
  tool_name: string
  title: string | null
  description: string
  input_schema: unknown
  auto_run: boolean
  definition_hash: string
}

// Lite Chat

export interface Conversation {
  id: string
  title: string
  model_name: string
  system_prompt: string | null
  mcp_enabled: boolean
  /** Every turn uses local backends only. */
  local_only: boolean
  archived: boolean
  created_at: number
  updated_at: number
}

/** A page of a conversation's newest messages before `before_seq`. */
export interface ConversationDetail {
  conversation: Conversation
  messages: ChatMessage[]
  has_more: boolean
  next_before_seq: number | null
}

export type ContentPart =
  | { type: 'text'; text: string }
  | { type: 'thinking'; text: string }
  | { type: 'redacted_thinking'; data: string }
  | { type: 'image'; source: { type: 'url'; url: string } | { type: 'base64'; media_type: string } }

export interface ToolCall {
  id: string
  name: string
  arguments: string
}

export type MessageStatus = 'complete' | 'streaming' | 'pending_approval' | 'denied' | 'error'

export interface ChatMessage {
  id: string
  conversation_id: string
  seq: number
  role: 'system' | 'user' | 'assistant' | 'tool'
  content: ContentPart[]
  tool_calls: ToolCall[]
  tool_call_id: string | null
  status: MessageStatus
  model_name: string | null
  input_tokens: number | null
  output_tokens: number | null
  error: string | null
  created_at: number
}

export interface SendMessageRequest {
  content: string
  model_name?: string
  mcp_enabled?: boolean
  local_only?: boolean
  temperature?: number
  max_tokens?: number
  reasoning_effort?: string
}

export interface UsageFrame {
  input_tokens: number
  output_tokens: number
  cache_read_tokens: number
  cache_write_tokens: number
  reasoning_tokens: number
  cost_nusd: number
  tokens_per_sec: number | null
  ttft_ms: number | null
  duration_ms: number | null
  estimated: boolean
}

export type ChatStreamEvent =
  | { event: 'message_start'; data: { message_id: string; conversation_id: string; model: string } }
  | { event: 'text_delta'; data: { text: string } }
  | { event: 'reasoning_delta'; data: { text: string } }
  | { event: 'tool_call'; data: { call_id: string; name: string; arguments: string; auto_run: boolean } }
  | { event: 'tool_approval_required'; data: { message_id: string; tool_calls: ToolCall[] } }
  | { event: 'tool_result'; data: { call_id: string; name: string; content: string; is_error: boolean } }
  | { event: 'usage'; data: UsageFrame }
  | { event: 'done'; data: { message_id: string; status: 'complete' | 'pending_approval' | 'error' } }
  | { event: 'error'; data: { code: string; message: string } }

// Admin: users

export interface AdminUser extends UserSummary {
  oidc_issuer: string | null
  oidc_groups: string[]
  failed_logins: number
  locked_until: number | null
  api_key_count: number
}

// Admin: OIDC

export interface OidcSettings {
  enabled: boolean
  display_name: string
  issuer_url: string
  client_id: string
  has_client_secret: boolean
  network_scope: NetworkScope
  scopes: string[]
  groups_claim: string
  admin_groups: string[]
  group_policies: Record<string, string>
  auto_provision: boolean
}

export interface OidcTestResult {
  ok: boolean
  issuer: string | null
  authorization_endpoint: string | null
  jwks_uri: string | null
  error: string | null
}

// Admin: global API key settings

export interface AuthSettings {
  api_key_max_ttl_secs: number | null
}

// Admin: backends, models and routes

export type BackendKind = 'openai_compat' | 'ollama' | 'anthropic'

export interface LoadedModelInfo {
  id: string
  size_vram_bytes: number | null
  context_length: number | null
  expires_at: number | null
}

export interface Backend {
  id: string
  name: string
  kind: BackendKind
  preset: string | null
  base_url: string
  network_scope: NetworkScope
  has_api_key: boolean
  headers: Record<string, string>
  extra_params: string[]
  api_version: string | null
  enabled: boolean
  is_local: boolean
  priority: number
  weight: number
  max_concurrency: number | null
  connect_timeout_ms: number
  first_byte_timeout_ms: number
  idle_timeout_ms: number
  total_timeout_ms: number
  discovery_enabled: boolean
  source: 'admin' | 'config' | 'setup' | 'discovery'
  health_status: 'healthy' | 'degraded' | 'down' | null
  health_checked_at: number | null
  last_error: string | null
  loaded_models: LoadedModelInfo[]
  in_flight: number
  live_tokens_per_sec: number
  avg_tokens_per_sec: number | null
  created_at: number
  updated_at: number
}

export interface BackendTestResult {
  ok: boolean
  latency_ms: number
  models_found: number
  loaded_models: LoadedModelInfo[]
  error: string | null
}

export interface DiscoverResult {
  discovered: number
  created_models: number
  updated_routes: number
}

export interface ProbeCandidate {
  preset: string
  kind: BackendKind
  base_url: string
  reachable: boolean
  models_count: number
  already_configured: boolean
}

export interface ModelRoute {
  id: string
  model_id?: string
  backend_id: string
  upstream_model: string
  priority: number
  weight: number
  enabled: boolean
}

export interface AdminModel {
  id: string
  name: string
  display_name: string
  description: string
  kind: ModelKind
  capabilities: string[]
  context_window: number | null
  max_output_tokens: number | null
  enabled: boolean
  visible: boolean
  source: 'admin' | 'config' | 'discovery'
  prices: PriceTier[]
  routes: ModelRoute[]
  created_at: number
  updated_at: number
}

// Admin: MCP and tools

export interface McpTool {
  server_id: string
  name: string
  qualified_name: string
  title: string | null
  description: string
  input_schema: unknown
  definition_hash: string
  approved_hash: string | null
  pinned: boolean
  enabled: boolean
  auto_run: boolean
  approved_at: number | null
}

/** `POST /api/admin/mcp/servers/{id}/tools/{tool}/approve`. */
export interface ApproveToolRequest {
  /** The definition the admin reviewed; a changed tool gives HTTP 409. */
  definition_hash: string
  enabled?: boolean
  auto_run?: boolean
}

export interface McpGrant {
  policy_id: string
  allowed_tools: string[]
}

export interface McpServer {
  id: string
  slug: string
  name: string
  transport: 'http' | 'stdio' | 'builtin'
  url: string | null
  network_scope: NetworkScope
  has_auth_secret: boolean
  headers: Record<string, string>
  config_key: string | null
  enabled: boolean
  source: 'admin' | 'config' | 'builtin'
  tool_timeout_ms: number
  status: string | null
  last_error: string | null
  last_synced_at: number | null
  tools: McpTool[]
  access: McpGrant[]
  created_at: number
  updated_at: number
}

export interface SearchSettings {
  enabled: boolean
  provider: 'searxng' | 'brave' | 'tavily'
  base_url: string
  network_scope: NetworkScope
  has_api_key: boolean
  max_results: number
  timeout_ms: number
  auto_run: boolean
}

export interface SearchTestResult {
  ok: boolean
  results_count: number
  sample_titles: string[]
  error: string | null
}

export interface FetchConfig {
  enabled: boolean
  auto_run: boolean
  allow_http: boolean
  blocked_cidrs: string[]
  allowed_domains: string[]
  blocked_domains: string[]
  max_response_bytes: number
  max_output_chars: number
  timeout_ms: number
  max_redirects: number
}

export interface FetchTestResult {
  ok: boolean
  status: number | null
  title: string | null
  bytes_read: number
  excerpt: string | null
  error: string | null
}

// Admin: security and audit

export interface PqTlsPosture {
  mode: 'prefer' | 'strict_tls13' | 'classical'
  min_version: string
  key_exchange_groups: string[]
  preferred_group: string | null
  hybrid_pq_preferred: boolean
  classical_fallback: boolean
  inbound_tls: boolean
  provider: string
}

export interface PqStatus {
  tls: PqTlsPosture
  envelope: {
    enabled: boolean
    kem_level: string | null
    algorithm: string | null
    kek_fingerprint: string | null
    dek_version: number
    dek_created_at: number | null
    secrets_total: number
    secrets_on_old_keys: number
  }
  audit: {
    enabled: boolean
    algorithm: string
    key_id: string | null
    entries_total: number
    entries_signed: number
  }
}

export interface DekRotationReport {
  previous_version: number
  new_version: number
  kek_fingerprint: string
  kem_level: string
  secrets_rewrapped: number
  rotated_at: number
}

export interface AuditVerificationReport {
  valid: boolean
  entries_checked: number
  signatures_verified: number
  unsigned_entries: number
  first_invalid_id: number | null
  failure: string | null
  head_hash: string | null
  verified_at: number
}

export interface AuditRecord {
  id: number
  ts: number
  actor: { kind: 'user' | 'api_key' | 'system' | 'anonymous'; user_id: string | null; api_key_id: string | null }
  action: string
  target_type: string | null
  target_id: string | null
  outcome: 'success' | 'failure' | 'denied'
  ip: string | null
  request_id: string | null
  details: unknown
  entry_hash: string | null
  signed: boolean
  pq_key_id: string | null
}

export interface AuditPage {
  items: AuditRecord[]
  next_before_id: number | null
}
