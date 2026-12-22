export const apiPrefix = '/api/v1'

export class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string, public retryable = false) {
    super(message)
  }
}

export async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(apiPrefix + path, options)
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    if (response.status === 401 && path !== '/session' && (!payload?.error?.code || payload.error.code === 'LOGIN_REQUIRED')) {
      window.dispatchEvent(new Event('session-expired'))
    }
    if (response.status === 403 && payload?.error?.code === 'SCAN_KEY_REQUIRED') window.dispatchEvent(new Event('scan-grant-expired'))
    throw new ApiError(response.status, payload?.error?.message ?? '요청을 처리할 수 없습니다.',
      payload?.error?.code, payload?.error?.retryable === true)
  }
  return response.status === 204 ? undefined as T : response.json()
}

export function jsonPost(data: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) }
}

export type Environment = 'production' | 'test' | 'unknown'
export type RunState = 'queued' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled'
export type RunKind = 'har' | 'discover' | 'scan' | 'verify_actor' | 'retest'
export type Severity = 'informational' | 'low' | 'medium' | 'high'
export type Project = {
  alias?: string, archived?: boolean, last_at?: string, last_count?: number,
  id: string, url: string, origin: string, environment: Environment, created_at: string,
  owner_id?: string, revision?: number, scope_paths?: string[], is_example?: boolean, reviewed_environment?: Environment | null,
  start_mode?: 'online' | 'har', last_run_id?: string | null, last_kind?: RunKind, last_state?: RunState,
}
export type Session = {
  authenticated: true, session_expires_at?: number,
  user: { id: string, username: string, role: 'admin' | 'member' },
  scan_authorized: boolean, grant_expires_at: number | null,
}
export type KnowledgeSource = {
  id: string, title: string, section: string, url: string, text: string,
  role: 'definition' | 'remediation' | 'verification' | 'caution',
  collected_at: string, sha256: string, license: string, revision: string,
}
export type KnowledgeMode = 'hybrid' | 'lexical'
export type KnowledgeSearch = {
  items: KnowledgeSource[], mode: KnowledgeMode, snapshot: string,
  references: KnowledgeSource[], reference_snapshot: string | null,
}
export type CitedParagraph = { text: string, citation_ids: string[] }
export type FindingKnowledge = {
  status: 'ready' | 'abstained', reason_code: string | null,
  sources: KnowledgeSource[], snapshot: string | null, mode: KnowledgeMode,
  verified_guidance?: CitedParagraph[],
}
export type ExplanationIntent = 'explain' | 'remediate' | 'retest' | 'cautions'
export type Explanation = {
  id: string, intent: ExplanationIntent,
  status: 'queued' | 'running' | 'answered' | 'abstained' | 'failed' | 'unknown_outcome',
  reason_code: string | null, paragraphs: CitedParagraph[],
  sources: KnowledgeSource[], snapshot: string | null,
  verified_guidance?: CitedParagraph[], ai_citation_ids?: string[], can_retry?: boolean, retry_after_seconds?: number,
}
export type Health = {
  knowledge?: {
    indexed_at?: number, reference_at?: number, search_ready: boolean, embedding_ready: boolean, ai_configured: boolean,
    documents: number, chunks: number, snapshot: string | null, ai_worker_ready?: boolean,
    reference_ready?: boolean, reference_documents?: number, reference_chunks?: number,
  },
  database: boolean, worker: boolean, har_ready: boolean, online_ready: boolean,
  online_reason?: string | null, release?: string,
  engine: { core: string, pscanrules: string, groups: number, rules: number, threshold: string },
}
export type Run = {
  id: string, project_id: string, state: RunState, stage: string, finding_count?: number,
  kind?: RunKind, plan_id?: string | null, baseline_run_id?: string | null,
  created_at: string, started_at: string | null, finished_at: string | null,
  cancel_requested: boolean, reason_code: string | null,
  coverage: {
    total: number, included: number, imported: number, invalid: number, oversized: number, missing_body: number,
    out_of_scope: number, unlinked_alerts: number, unknown_variants: number, source: string,
    example?: 'baseline' | 'fixed',
    import_error?: boolean, pagination_incomplete?: boolean, out_of_profile_alerts?: number, origin: string,
    online?: { pages?: number, requests?: number, inputs?: number, blocked?: number, truncated?: boolean, complete?: boolean, reason_codes?: string[] },
    origin_counts?: Record<string, number>, sample_kind?: string, note?: string, exact_path?: boolean,
    original_sha256?: string, source_sha256?: string, cookie_header_coverage?: string, set_cookie_header_count?: number,
  },
}
export type LoginEvent = {
  id: number, kind: 'login_success' | 'login_failure' | 'logout', created_at: string,
  username?: string | null,
}
export type RunActivity = Pick<Run, 'id' | 'state' | 'created_at' | 'started_at' | 'finished_at'> & {
  project_alias?: string, note?: string, sample_kind?: string, origin: string, finding_count: number, kind?: RunKind, requested_by?: string | null, username?: string | null,
}
export type Finding = {
  id: string, run_id: string, plugin_id: string, alert_ref: string, group: string, title: string,
  severity: Severity, verification: 'observation' | 'candidate' | 'reproduced' | 'inconclusive' | 'blocked', confidence: string,
  known_variant: boolean, entry_index: number, message_id: string, parameter_tag: string,
  path?: string, path_tag?: string, matched_text_sha256: string | null,
}
export type Evidence = {
  entry_index: number, method: string, status: number, origin: string, path: string, path_tag: string,
  source?: string,
  query_present: boolean, captured_at: string, request_header_count: number, body_bytes: number,
  body_sha256: string | null, entry_sha256: string, analysis_sha256: string, body_complete: boolean,
  response_headers_rewritten: string[],
  response_headers: Record<string, { count: number, values?: string[] }>,
  set_cookie_attributes: { secure: boolean, http_only: boolean, same_site: string | null }[],
}
export type FindingDetail = Finding & {
  evidence: Evidence | null,
  engine?: { core: string, pscanrules: string, threshold: string, lock_sha256: string } | null,
  case?: import('./workflow-api').RunCase | null,
}
