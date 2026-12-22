import { useEffect, useState } from 'react'
import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom'
import { ArrowLeft, ClipboardCheck, Download, History, RotateCw } from 'lucide-react'
import { api, apiPrefix, jsonPost, type Run, type RunKind } from './api'
import { useAction, useResource } from './resource'
import { CardTitle, Notice, Title } from './ui'
import type { CaseEvidence, CaseResult, Comparison, ComparisonState, ReportDownload, RunCase, RunEvent } from './workflow-api'

const runTitles: Record<RunKind, string> = {
  har: 'HAR 보안 분석', discover: '페이지·입력 발견', scan: '온라인 보안 검사', verify_actor: '대상 계정 확인', retest: '재검사',
}
const verificationLabels: Record<CaseResult, string> = {
  not_run: '미실행', blocked: '차단됨', inconclusive: '확인 불가', no_violation_observed: '위반 미관찰',
  observation: '관찰', candidate: '의심', reproduced: '재현',
}
const comparisonLabels: Record<ComparisonState, string> = {
  persistent: '동일 문제 관찰', fix_observed: '개선 관찰', unverifiable: '확인 불가', incomparable: '비교 불가',
}
const reasonLabels: Record<string, string> = {
  ENGINE_UNVERIFIED: '응답 분석기의 준비 상태를 확인하지 못했습니다. 운영자에게 실행기 상태 확인을 요청하세요.',
  ZAP_API_UNAVAILABLE: '응답 분석기(ZAP)에 연결하지 못했습니다. 운영자에게 분석기 연결 상태 확인을 요청하세요.',
  BROWSER_UNVERIFIED: '수집용 브라우저의 준비 상태를 확인하지 못했습니다. 운영자에게 브라우저 상태 확인을 요청하세요.',
  ENGINE_FAILURE: '분석기가 작업을 마치지 못했습니다. 운영자에게 이 작업의 상태 코드를 전달하세요.',
  COMPARISON_SCOPE_CHANGED: '두 작업의 검사 범위가 달라 직접 비교하기 어렵습니다.',

  RESULT_WRITE_FAILED: '결과 저장에 실패했습니다. 저장 공간과 실행기 상태를 확인한 뒤 다시 시도하세요.',
  POSITIVE_FIX_EVIDENCE_MISSING: '경고는 반복되지 않았지만 수정 여부를 판단할 정상 대조 기록이 부족합니다.',
  RETEST_CASE_INCOMPLETE: '재검사의 관찰 기록이 불완전합니다.',
  NETWORK_UNVERIFIED: '네트워크 격리 확인이 필요합니다.',
  WORKER_INTERRUPTED: '작업을 처리하던 실행기가 중단되었습니다. 운영자에게 실행기 상태 확인을 요청하세요.',
  ACTIVE_CHECK_UNAVAILABLE: '현재 실행기에서 이 검사 기법을 사용할 수 없습니다.',
  IDENTITY_MISMATCH: '확인한 계정과 지정한 계정이 일치하지 않습니다.',
  IDENTITY_CONFIRMED: '지정한 계정 식별값을 확인했습니다.',
  IDENTITY_UNCONFIRMED: '응답에서 지정한 계정 식별값을 확인할 수 없습니다.',
  IDENTITY_OR_RESOURCES_UNCONFIRMED: 'A/B 계정과 시험 자료를 모두 확인할 수 없습니다.',
  FIXED_TEMPLATE_ONLY: '승인한 고정 시험 패턴으로 확인한 결과입니다.',
  CONTROL_OR_RESPONSE_UNCONFIRMED: '정상 대조 또는 시험 응답을 확인할 수 없습니다.',
  PRIVATE_TEST_MARKER_OBSERVED: '다른 시험 계정에서 비공개 표식을 확인했습니다.',
  SHARING_EXPECTED: '설정한 정상 열람 범위에 해당합니다.',
  PRIVATE_MARKER_NOT_OBSERVED: '비공개 표식은 관찰되지 않았고 지정한 접근 거부 문구가 확인되었습니다.',
  ACCESS_DENIAL_REQUIRES_REVIEW: '설정한 접근 거부 근거를 확인할 수 없습니다.',
  INCOMPLETE_COVERAGE: '분석 범위의 일부를 확인할 수 없습니다.',
  REQUEST_BUDGET_EXCEEDED: '요청 한도에 도달했습니다.',
  PLAN_CHANGED: '기준 검사와 실행 계획이 다릅니다.',
  MISSING_POSITIVE_CONTROL: '정상 동작 대조를 확인할 수 없습니다.',
}

const domXss = 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html'
const codeGuidance: Record<string, { text: string, url: string, source: string }> = {
  'source-map-reference': {
    text: '브라우저 개발자 도구에서 참조된 소스맵이 실제 공개되는지 확인하세요. 공개된 경우 원본 경로, 소스 내용과 비밀값 포함 여부를 검토하세요.',
    url: 'https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage/',
    source: 'OWASP 웹페이지 정보 노출 테스트',
  },
  'dynamic-eval-call': {
    text: '표시된 줄의 eval에 사용자 입력이 도달하는지 추적하세요. JSON 처리는 JSON.parse처럼 데이터 전용 API를 사용하세요.',
    url: domXss, source: 'OWASP DOM XSS 방어 지침',
  },
  'html-assignment': {
    text: '표시된 줄의 innerHTML에 외부 입력이 들어가는지 확인하세요. 텍스트는 textContent로 넣고 HTML이 필요하면 검증된 정화기를 사용하세요.',
    url: domXss, source: 'OWASP DOM XSS 방어 지침',
  },
  'private-key-marker': {
    text: '표식이 실제 키인지 배포본과 원본 설정을 대조하세요. 노출된 실제 키는 폐기·교체하고 공개 파일에서 제거하세요.',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
    source: 'OWASP 비밀정보 관리 지침',
  },
}

export function runTitle(kind: RunKind | undefined) {
  return runTitles[kind ?? 'har'] ?? '검사 작업'
}

export function reasonText(code: string) {
  return reasonLabels[code] ?? '기록만으로 원인을 특정하기 어렵습니다. 운영자에게 상세 상태 코드를 전달하세요.'
}

export function VerificationBadge({ value }: { value: CaseResult }) {
  const style = value === 'reproduced' ? 'status-failed' : value === 'candidate' || value === 'inconclusive' ? 'status-partial' : 'neutral'
  return <span className={'pill ' + style}>{verificationLabels[value] ?? '확인 불가'}</span>
}

function evidenceLabel(value: boolean) {
  return value ? '예' : '아니오'
}

function EvidenceSummary({ label, evidence }: { label: string, evidence: CaseEvidence | null }) {
  const hash = evidence?.body_sha256 ?? evidence?.response_hash
  return <section className="case-evidence">
    <h4>{label}</h4>
    {!evidence || Object.keys(evidence).length === 0 ? <p className="muted">기록 없음</p> : <dl className="facts vertical">
      {typeof evidence.status === 'number' && <><dt>응답 상태</dt><dd>HTTP {evidence.status}</dd></>}
      {typeof evidence.complete === 'boolean' && <><dt>응답 기록 확인</dt><dd>{evidenceLabel(evidence.complete)}</dd></>}
      {typeof evidence.identity_confirmed === 'boolean' && <><dt>실제 계정 확인</dt><dd>{evidenceLabel(evidence.identity_confirmed)}</dd></>}
      {typeof evidence.marker_present === 'boolean' && <><dt>비공개 표식 관찰</dt><dd>{evidenceLabel(evidence.marker_present)}</dd></>}
      {typeof evidence.positive_denial === 'boolean' && <><dt>접근 거부 문구 관찰</dt><dd>{evidenceLabel(evidence.positive_denial)}</dd></>}
      {typeof evidence.executed === 'boolean' && <><dt>시험 실행 신호</dt><dd>{evidenceLabel(evidence.executed)}</dd></>}
      {typeof evidence.reflected === 'boolean' && <><dt>입력값 반사</dt><dd>{evidenceLabel(evidence.reflected)}</dd></>}
      {typeof evidence.escaped === 'boolean' && <><dt>HTML 이스케이프 관찰</dt><dd>{evidenceLabel(evidence.escaped)}</dd></>}
      {evidence.is_login && <><dt>로그인 화면</dt><dd>관찰됨</dd></>}
      {evidence.is_blocked && <><dt>요청 차단</dt><dd>관찰됨</dd></>}
    </dl>}
    {hash && /^[a-f0-9]{64}$/i.test(hash) && <details><summary>증거 무결성</summary><code>{hash}</code></details>}
  </section>
}

export function CaseDetail({ item }: { item: RunCase }) {
  const guide = item.kind === 'code' && item.pattern ? codeGuidance[item.pattern] : undefined
  const ab = item.rule_id === 'SL-AUTHZ-READ-01' && !!item.resource_id && !!item.actor_id
  const expected = item.reason_code === 'SHARING_EXPECTED' ? 'B 열람 허용' :
    ['PRIVATE_MARKER_NOT_OBSERVED', 'PRIVATE_TEST_MARKER_OBSERVED'].includes(item.reason_code ?? '') ? 'B 열람 거부' : '기록에서 확인 불가'
  return <>
    {ab && <p><strong>A의 자료를 B 계정에서 열람한 기록</strong><br />예상 권한 · {expected}</p>}
    {item.kind === 'authz' && !ab && <p>소유자와 열람 계정을 확인할 기록이 부족합니다.</p>}
    {item.reason_code && <p>{ab ? '실제 관찰 · ' : ''}{reasonText(item.reason_code)}</p>}
    {item.reason_code && <details><summary>판정 코드 보기</summary><code>{item.reason_code}</code></details>}
    {typeof item.positive_control === 'boolean' && <p className="muted">정상 대조 확인 {evidenceLabel(item.positive_control)}</p>}
    {!!item.evidence_entry_indices?.length && <p className="muted">연결된 증거 항목 {item.evidence_entry_indices.map(index => '#' + index).join(', ')}</p>}
    {item.kind === 'code' && <dl className="facts">
      {item.pattern && /^[a-z0-9_.-]{1,80}$/i.test(item.pattern) && <><dt>관찰 패턴</dt><dd>{item.pattern}</dd></>}
      {typeof item.line === 'number' && <><dt>줄 번호</dt><dd>{item.line}</dd></>}
      {item.file_sha256 && /^[a-f0-9]{64}$/i.test(item.file_sha256) && <><dt>파일 SHA-256</dt><dd><code>{item.file_sha256}</code></dd></>}
    </dl>}
    {guide && <div className="notice">
      <p>{guide.text}</p>
      <a className="inline-link" href={guide.url} target="_blank" rel="noopener noreferrer">{guide.source}</a>
    </div>}
    <div className="case-evidence-grid">
      <EvidenceSummary label={ab ? 'A · 소유자의 정상 열람' : '정상 대조'} evidence={item.baseline} />
      <EvidenceSummary label={ab ? 'B · 다른 계정의 열람' : '시험 관찰'} evidence={item.probe} />
      <EvidenceSummary label={ab ? 'B · 열람 결과 재확인' : '다시 확인'} evidence={item.recheck} />
    </div>
  </>
}

function Reports({ run }: { run: Run }) {
  const [params] = useSearchParams()
  const before = run.kind==='har' && (run.state==='completed' || run.state==='partial') ? params.get('before') || undefined : undefined
  return <ReportFiles key={run.id+(before || '')} run={run} before={before}/>
}

function ReportFiles({run,before}:{run:Run,before?:string}) {
  const action = useAction()
  const [reports, setReports] = useState<Partial<Record<ReportDownload['format'], ReportDownload>>>({})
  const formats = [['json', 'JSON'], ['markdown', 'Markdown']] as const
  return <section className="card padded">
    <CardTitle icon={Download} title="결과 보고서" description="검사 상태, 관찰 범위, 마스킹한 증거를 파일로 저장합니다." />
    {before && <p className="review-count">선택한 이전 HAR와의 비교, 증거 연결, 보류 사유도 함께 저장합니다. 기준 {before.slice(0,8)}…</p>}
    <div className="actions">{formats.map(([format, label]) => {
      const report = reports[format]
      return report ? <a key={format} className="button primary" href={apiPrefix + '/reports/' + encodeURIComponent(report.id)}
        download={'sitelens-' + run.id + (format === 'json' ? '.json' : '.md')}>{label} 내려받기 <Download size={16} /></a>
        : <button key={format} className="button secondary" type="button" disabled={action.busy} onClick={() => {
          void action.run(() => api<ReportDownload>('/runs/' + encodeURIComponent(run.id) + '/reports', jsonPost({ format, before })), result => {
            setReports(previous => ({ ...previous, [format]: result }))
          })
        }}>{label} 보고서 만들기</button>
    })}</div>
    {action.busy && <p className="muted" role="status">보고서를 만드는 중입니다.</p>}
    {action.error && <Notice error>{action.error}</Notice>}
  </section>
}

type CaseProps = { run: Run, cases?: RunCase[], caseError?: string, groupCount?: number }
export function RunOverview({ run, cases, caseError, groupCount }: CaseProps) {
  const running = run.state === 'running' || run.state === 'queued'
  if (running) return <section className="card padded"><h2>검사 진행 중</h2><p className="muted">이 화면이 자동으로 갱신됩니다. 작업이 끝나면 결과와 증거를 확인할 수 있습니다.</p></section>
  const har = !run.kind || run.kind === 'har'
  const complete = run.state === 'completed'
  const count = run.finding_count ?? 0
  return <section className="card padded focus-overview">
    <h2>{run.state==='partial'?'일부만 확인한 결과':complete?'이번 검사에서 확인한 내용':'분석이 끝나기 전에 종료됐습니다'}</h2>
    <p>{complete || run.state === 'partial' ? (count ? count + '회 관찰' + (groupCount === undefined ? '' : ' · ' + groupCount + '개 그룹') + '. 같은 경고가 여러 응답에서 관찰되면 각각 집계합니다.' :
      '확인한 범위에서만 경고가 없습니다. 기록하지 않은 화면은 별도 확인이 필요합니다.') : '작업이 중간에 종료되었습니다. 저장된 경고 ' + count + '건입니다. 아래 작업 상태에서 원인을 확인하세요.'}</p>
    {har ? <p className="muted">HAR 기록에서 확인한 응답 설정입니다. 소스 코드와 역할별 권한은 별도로 점검할 수 있습니다.</p> : <>
      {caseError ? <Notice error>{caseError}</Notice> : !cases ? <p role="status">판정 기록을 읽는 중…</p> :
        <dl className="case-overview">{[['xss', 'XSS'], ['authz', '접근 권한']].map(([kind, label]) => {
          const subset = cases.filter(c => c.kind === kind)
          const counts = new Map<CaseResult, number>()
          for (const entry of subset) counts.set(entry.verification, (counts.get(entry.verification) ?? 0) + 1)
          const order: CaseResult[] = ['reproduced', 'candidate', 'inconclusive', 'blocked', 'not_run', 'observation', 'no_violation_observed']
          const first = order.map(state => subset.find(item => item.verification === state)).find(Boolean)
          return <div key={kind}><dt>{label}</dt><dd>{first ? <a href={'#case-' + first.id} onClick={() => {
            const detail = document.getElementById('case-' + first.id)
            if (detail instanceof HTMLDetailsElement) detail.open = true
          }}>
            {order.filter(state => counts.has(state)).map(state => verificationLabels[state] + ' ' + counts.get(state) + '건').join(' · ')} ›</a> : '점검 기록 없음'}</dd></div>
        })}</dl>}
      <p className="muted">SQL 인젝션 방어는 Python 소스에서 따로 점검합니다.</p>
    </>}
    <Link className="inline-link" to="/focus/sql">코드·권한 기록 집중 점검 열기</Link>
  </section>
}

export function RunSupplement({ run, cases, caseError }: CaseProps) {
  const running = run.state === 'queued' || run.state === 'running'
  const base = '/runs/' + encodeURIComponent(run.id)
  const { data: events, error: eventError } = useResource<RunEvent[]>(base + '/events', 0, running ? 2000 : 0)
  const { hash } = useLocation()
  useEffect(() => {
    if (!cases?.length || !hash.startsWith('#case-')) return
    const element = document.getElementById(hash.slice(1))
    if (element instanceof HTMLDetailsElement) {
      element.open = true
      element.querySelector('summary')?.focus({ preventScroll: true })
      element.scrollIntoView({ block: 'start' })
    }
  }, [hash, cases])
  return <>
    {run.kind && run.kind !== 'har' && <section className="card padded">
      <CardTitle icon={ClipboardCheck} title="검사 케이스" description="정상 대조, 시험 관찰, 재확인과 각 케이스의 판정을 확인합니다." />
      {caseError && <Notice error>{caseError}</Notice>}
      {!cases && !caseError && <p className="muted" role="status">케이스 기록을 불러오는 중입니다.</p>}
      {cases?.length === 0 && <p className="muted">{running ? '아직 기록된 케이스가 없습니다.' : '기록된 케이스가 없습니다.'}</p>}
      <div className="workflow-stack">{cases?.map(item => <details id={'case-' + item.id} className="workflow-item workflow-details" key={item.id}>
        <summary><span>{({ authz: 'A/B 읽기 권한', xss: '반사형 XSS', code: '공개 코드 관찰' } as Record<string,string>)[item.kind] ?? item.rule_id}</span><VerificationBadge value={item.verification} /></summary>
        <CaseDetail item={item} />
      </details>)}</div>
    </section>}
    <section className="card padded">
      <CardTitle icon={History} title="작업 타임라인" description="접수부터 종료까지 기록한 상태를 표시합니다." />
      {eventError && <Notice error>{eventError}</Notice>}
      {!events && !eventError && <p className="muted" role="status">상태 기록을 불러오는 중입니다.</p>}
      {events?.length === 0 && <p className="muted">저장된 상태 기록이 없습니다.</p>}
      {!!events?.length && <ol className="workflow-list">{[...events].sort((a, b) => a.sequence - b.sequence).map(event => <li key={event.id}>
        <strong>{event.message}</strong><small><time dateTime={event.created_at}>{new Date(event.created_at).toLocaleString('ko-KR')}</time></small>
      </li>)}</ol>}
    </section>
    {!running && <Reports run={run} />}
  </>
}

function ComparisonEvidence({ item, side, runId }: { item: Comparison['items'][number], side: 'before' | 'after', runId?: string | null }) {
  const { pathname, search } = useLocation()
  const finding = side === 'before' ? item.before_finding_id : item.after_finding_id
  const caseId = side === 'before' ? item.before_case_id : item.after_case_id
  const state = side === 'before' ? item.before_verification : item.after_verification
  const target = caseId && runId ? '/runs/' + runId + '#case-' + caseId : finding ? '/findings/' + finding : null
  return <>{state ? <VerificationBadge value={state} /> : <span>{finding ? '경고 관찰' : '연결된 관찰 없음'}</span>}
    {target && <Link className="inline-link" to={target} state={{ comparison: pathname + search }}>{side === 'before' ? '이전 증거' : '이번 증거'} 보기</Link>}</>
}

export function ComparisonReturn() {
  const target = useLocation().state?.comparison
  return typeof target === 'string' && /^\/runs\/[a-f0-9]{32}\/compare(?:\?status=[a-z_]+)?$/.test(target)
    ? <Link className="back" to={target}><ArrowLeft size={16} /> 비교 목록으로 돌아가기</Link> : null
}

export function ComparePage() {
  const [params, setParams] = useSearchParams()
  const selected = params.get('status') || ''
  const filter = Object.hasOwn(comparisonLabels, selected) ? selected : 'all'
  const setFilter = (value: string) => setParams(value === 'all' ? {} : { status: value }, { replace: true })
  const { id } = useParams()
  const { data: comparison, error } = useResource<Comparison>('/runs/' + encodeURIComponent(id ?? '') + '/comparison')
  const items = comparison?.items.filter(item => filter === 'all' || item.status === filter)
    .sort((a,b) => Number(b.status === 'fix_observed') - Number(a.status === 'fix_observed')) ?? []
  return <>
    <Link className="back" to={'/runs/' + id}><ArrowLeft size={16} /> 재검사 결과</Link>
    <Title label="" title="재검사 비교" description="기준 검사와 이번 검사에서 비교할 수 있는 증거를 확인합니다." />
    {error && <Notice error>{error}</Notice>}
    {!comparison && !error && <p className="muted" role="status">비교 결과를 불러오는 중입니다.</p>}
    {comparison && <section className="card padded">
      <CardTitle icon={RotateCw} title="증거 비교 결과" description="동일 조건에서 정상 대조와 개선 근거를 확인한 경우에만 개선으로 표시합니다." />
      {comparison.baseline_run_id && <Link className="inline-link" to={'/runs/' + comparison.baseline_run_id}>기준 검사 열기</Link>}
      <div className="comparison-filters actions" role="group" aria-label="비교 판정 필터">
        <button className="button secondary" aria-pressed={filter === 'all'} onClick={() => setFilter('all')}>전체 {comparison.items.length}건</button>
        {Object.entries(comparisonLabels).map(([state, label]) => <button key={state} className="button secondary"
          aria-pressed={filter === state} onClick={() => setFilter(state as ComparisonState)}>{label} {comparison.summary[state as ComparisonState] ?? 0}건</button>)}</div>
      {comparison.items.length === 0 && <Notice>저장된 비교 항목이 없습니다.</Notice>}
      {!!comparison.items.length && !items.length && <p>이 판정에 해당하는 항목이 없습니다.</p>}
      {!!items.length && <div className="table-wrap"><table className="compare-table">
        <thead><tr><th>검사 규칙</th><th>판정</th><th>수정 전</th><th>수정 후</th></tr></thead>
        <tbody>{items.map(item => <tr key={item.key}><td>{item.rule_title}<small>{item.rule_id}</small></td>
          <td><span className={'pill ' + (item.status === 'fix_observed' ? 'green' : 'neutral')}>{comparisonLabels[item.status]}</span>
            {item.reason_code && <details><summary>{reasonText(item.reason_code)}</summary><code>{item.reason_code}</code></details>}</td>
          <td><ComparisonEvidence item={item} side="before" runId={comparison.baseline_run_id} /></td>
          <td><ComparisonEvidence item={item} side="after" runId={comparison.run_id} /></td></tr>)}</tbody>
      </table></div>}
    </section>}
  </>
}
