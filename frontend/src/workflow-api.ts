export type CaseResult = 'not_run' | 'blocked' | 'inconclusive' | 'no_violation_observed' | 'observation' | 'candidate' | 'reproduced'
export type CaseEvidence = {
  status?: number, body_sha256?: string, response_hash?: string, complete?: boolean,
  identity_confirmed?: boolean, marker_present?: boolean, executed?: boolean, positive_denial?: boolean,
  reflected?: boolean, escaped?: boolean, is_login?: boolean, is_blocked?: boolean,
}
export type RunCase = {
  id: string, kind: string, rule_id: string, verification: CaseResult, reason_code: string | null,
  input_id: string | null, resource_id: string | null, actor_id: string | null,
  baseline: CaseEvidence | null, probe: CaseEvidence | null, recheck: CaseEvidence | null,
  evidence_entry_indices: number[], positive_control: boolean | null, comparison_key: string | null,
  pattern?: string, line?: number, file_sha256?: string,
}
export type RunEvent = { id: string | number, sequence: number, kind: string, message: string, created_at: string }
export type ComparisonState = 'persistent' | 'fix_observed' | 'unverifiable' | 'incomparable'
export type Comparison = {
  baseline_run_id: string | null, run_id: string, summary: Partial<Record<ComparisonState, number>>,
  items: { key: string, rule_id: string, rule_title: string, status: ComparisonState, reason_code: string | null,
    before_finding_id: string | null, after_finding_id: string | null, before_case_id?: string | null, after_case_id?: string | null,
    before_verification?: CaseResult | null, after_verification?: CaseResult | null }[],
}
export type ReportDownload = { id: string, format: 'json' | 'markdown', download_url: string }
