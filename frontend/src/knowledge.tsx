import { Notice } from './ui'
import { useEffect, useId, useRef, useState } from 'react'
import { BookOpen, ExternalLink, Search, Sparkles } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  api, jsonPost, type CitedParagraph, type Explanation, type ExplanationIntent, type FindingKnowledge,
  type KnowledgeSearch, type KnowledgeSource,
} from './api'
import { useResource } from './resource'
import { useWorkspace } from './workspace'
import { CveSearch } from './cve-search'

const modes = { hybrid: '키워드·의미 검색', lexical: '키워드 검색' }
const roles = { definition: '의미', remediation: '수정 방법', verification: '재검사', caution: '주의사항' }
const intents: [ExplanationIntent, string][] = [
  ['explain', '문제 설명'], ['remediate', '수정 방법'], ['retest', '재검사 방법'], ['cautions', '주의사항'],
]
const reasonMessages: Record<string, string> = {
  KNOWLEDGE_UNAVAILABLE: '공식 문서 색인을 사용할 수 없습니다.',
  BINDING_UNSUPPORTED: '이 경고 유형과 엔진 버전에 승인된 근거가 없습니다.',
  INSUFFICIENT_EVIDENCE: '근거가 부족해 설명을 보류했습니다.',
  CONFLICTING_EVIDENCE: '근거가 서로 달라 설명을 보류했습니다.',
  AI_NOT_CONFIGURED: 'AI 설명 미연결',
  AI_INVALID_RESPONSE: 'AI 응답의 형식이나 인용을 검증할 수 없습니다.',
  AI_TIMEOUT: '외부 AI 응답을 기다리는 시간이 초과되었습니다.',
  AI_RATE_LIMITED: '외부 AI의 요청 한도에 도달했습니다.',
  AI_UNAVAILABLE: '외부 AI에 연결할 수 없습니다.',
  AI_REDIRECT: '외부 AI 주소가 다른 곳으로 이동했습니다.',
  AI_RESPONSE_TOO_LARGE: '외부 AI 응답이 허용 크기를 초과했습니다.',
  EMBEDDING_UNAVAILABLE: 'AI 설명에 필요한 E5 검색을 사용할 수 없습니다.',
  AI_CONFIG_CHANGED: '설명을 생성하는 동안 AI 설정이 변경되었습니다.',
  AI_KNOWLEDGE_CHANGED: '설명에 사용할 공식 근거가 변경되었습니다.',
  AI_CONNECTION_FAILED: '외부 AI 서버 연결에 실패했습니다.',
  AI_INTERRUPTED: 'AI 설명 요청이 중단되었습니다.',
  AI_WORKER_UNAVAILABLE: 'AI 설명 작업자가 응답하지 않습니다.',
  AI_QUEUE_FULL: 'AI 설명 대기열이 가득 찼습니다.',
  AI_BUDGET_EXCEEDED: '이 검사 작업의 AI 설명 한도에 도달했습니다.',
  KNOWLEDGE_REVOKED: '승인 근거가 회수되어 설명을 보류했습니다.',
}

function reasonMessage(code: string | null, fallback: string) {
  return reasonMessages[code?.toUpperCase() ?? ''] ?? fallback
}

function officialUrl(value: string) {
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null
  } catch {
    return null
  }
}

type SourceEntry = { source: KnowledgeSource, snapshot: string | null }

function SourceList({ entries, anchorPrefix }: { entries: SourceEntry[], anchorPrefix?: string }) {
  return <ol className="knowledge-sources">
    {entries.map(({ source, snapshot }, index) => {
      const url = officialUrl(source.url)
      return <li key={source.id} className="knowledge-source"
        id={anchorPrefix ? anchorPrefix + '-' + index : undefined} tabIndex={anchorPrefix ? -1 : undefined}>
        <div className="card-heading">
          <div>
            <h3>{anchorPrefix && <span className="muted">[{index + 1}] </span>}{source.title}</h3>
            <p className="muted">{source.section}</p>
          </div>
          <span className="pill neutral">{roles[source.role]}</span>
        </div>
        <p className="knowledge-text">{source.text}</p>
        <div className="knowledge-source-actions">
          {url && <a className="inline-link" href={url} target="_blank" rel="noopener noreferrer">
            원문 열기 <ExternalLink size={15} aria-hidden="true" />
          </a>}
          <details>
            <summary>출처 정보</summary>
            <dl className="facts vertical">
              <dt>수집 시각</dt><dd><time dateTime={source.collected_at}>{source.collected_at}</time></dd>
              {snapshot && <><dt>스냅샷</dt><dd><code>{snapshot}</code></dd></>}
              <dt>리비전</dt><dd><code>{source.revision}</code></dd>
              <dt>라이선스</dt><dd>{source.license}</dd>
              <dt>SHA-256</dt><dd><code>{source.sha256}</code></dd>
            </dl>
          </details>
        </div>
      </li>
    })}
  </ol>
}

export function KnowledgePage() {
  const [params] = useSearchParams()
  const cves = params.get('tab') === 'cve'
  return <>
    <div className="page-title"><div>
      <h1>공식 보안 자료 검색</h1>
      <p>{cves ? 'NIST 국가 취약점 데이터베이스(NVD)에서 공개 CVE를 조회합니다.'
        : 'OWASP와 ZAP의 공식 자료를 검색합니다. 검색어는 이 워크스페이스에서 처리합니다.'}</p>
    </div></div>
    <nav className="actions" aria-label="보안 자료 유형">
      <Link className={'button ' + (!cves ? 'primary' : 'secondary')} to="/knowledge"
        aria-current={!cves ? 'page' : undefined}>공식 문서</Link>
      <Link className={'button ' + (cves ? 'primary' : 'secondary')} to="/knowledge?tab=cve"
        aria-current={cves ? 'page' : undefined}>취약점 DB</Link>
    </nav>
    {cves ? <CveSearch key={params.get('id') || ''} initial={/^CVE-\d{4}-\d{4,}$/i.test(params.get('id')||'')?params.get('id')! : ''}/> : <KnowledgeDocuments />}
  </>
}

function KnowledgeDocuments() {
  const { session } = useWorkspace()
  const [tick,update] = useState(0)
  const {data:health,error:healthError} = useResource<import('./api').Health>('/health/ready',tick,15000)
  const k=health?.knowledge
  const stamp=(t?:number)=>t ? new Date(t*1000).toLocaleString('ko-KR') : '기록 없음'
  const [input, setInput] = useState('')
  const [query, setQuery] = useState('')
  const [refresh, setRefresh] = useState(0)
  const path = query ? '/knowledge/search?q=' + encodeURIComponent(query) : null
  const { data, error } = useResource<KnowledgeSearch>(path, refresh)
  const unavailable = health?.knowledge?.search_ready === false && !health.knowledge.reference_ready
  const references = data?.references ?? []
  const count = (data?.items.length ?? 0) + references.length

  function runSearch(value: string) {
    if (value && !unavailable) {
      setQuery(value)
      setRefresh(current => current + 1)
    }
  }

  return <>
    <section className="card padded">
      <div className="review-line"><h2>워크스페이스 공식 자료</h2>
        <button className="button secondary" onClick={()=>update(n=>n+1)}>준비 상태 다시 확인</button></div>
      {healthError && <Notice error>{healthError}</Notice>}
      {k && <div className="review-copy">
        <p>검토 문서 {k.documents}개 · {k.search_ready ? (k.embedding_ready?'키워드 + 의미 검색':'키워드 검색'):'준비 필요'}<br/><small>색인 파일 갱신 {stamp(k.indexed_at)}</small></p>
        <p>OWASP·ZAP 참고 문서 {k.reference_documents ?? 0}개 · {k.reference_ready?'키워드 검색':'준비 필요'}<br/><small>색인 파일 갱신 {stamp(k.reference_at)}</small></p>
        <p>AI 설명 · {!k.ai_configured?'연결 설정 없음':k.ai_worker_ready?'작업자 준비됨 · 서버 응답 미확인':'작업자 대기 중'}</p>
        <small>문서 검색은 로컬에서 처리합니다. 외부 취약점 조회와 AI 설명은 별도로 요청할 때만 사용합니다.</small>
      </div>}
      {session.user.role==='admin' ? <details className="coverage-details" open={unavailable}><summary>관리자 색인 준비 방법</summary>
        <p>설치 폴더에서 가상 환경을 활성화하고 README의 공식 자료 준비 절차를 따르세요.</p>
        <p><code>sitelens knowledge-build --lexical-only</code> · 검토 문서 키워드 색인 준비</p>
        <p><code>sitelens knowledge-sync</code> · 외부 공식 자료 다운로드와 색인 갱신</p>
        <p><code>sitelens knowledge-status</code> · 상태 확인 후 위에서 다시 확인</p>
      </details> : unavailable && <Notice>관리자에게 공식 자료 색인 준비를 요청하세요.</Notice>}
      <form className="knowledge-search"  role="search" onSubmit={event => {
        event.preventDefault()
        runSearch(input.trim())
      }}>
        <div className="knowledge-query">
          <label htmlFor="knowledge-query">검색어</label>
          <div className="input-icon"><Search size={17} aria-hidden="true" />
            <input type="search" id="knowledge-query" value={input} maxLength={1000} required
              placeholder="예: 세션 쿠키의 Secure 속성" onChange={event => setInput(event.target.value)} />
          </div>
        </div>
        <button className="button primary" disabled={!input.trim() || unavailable}>검색</button>
      </form>
      {unavailable && <p className="notice" role="status">공식 문서 색인을 사용할 수 없습니다.</p>}
      {!unavailable && <div className="actions" aria-label="검색 예시">
        {['다른 사람 자료가 보여요', '소스맵 노출', 'SQL 인젝션', '쿠키 Secure'].map(value =>
          <button key={value} type="button" className="button secondary" onClick={() => {
            setInput(value)
            runSearch(value)
          }}>{value}</button>)}
      </div>}
    </section>
    {query && <section className="card padded knowledge-panel" aria-labelledby="knowledge-results">
      <div className="card-heading">
        <h2 id="knowledge-results">검색 결과</h2>
        {data && count > 0 && <span className="pill neutral">{count}개</span>}
      </div>
      {error && <p className="notice error" role="alert">{error}</p>}
      {!data && !error && <p className="muted" role="status">공식 문서를 검색하는 중입니다.</p>}
      {data && !count && <p className="muted" role="status">일치하는 공식 문서가 없습니다. 보안 용어나 규칙 ID로 검색해 보세요.</p>}
      {references.length > 0 && <>
        <h3>공식 문서 라이브러리</h3>
        <p className="muted">GitHub API로 동기화한 공식 문서입니다.</p>
        <SourceList entries={references.map(source => ({ source, snapshot: data?.reference_snapshot ?? null }))} />
      </>}
      {data && data.items.length > 0 && <>
        <h3>검사 규칙에 연결된 근거</h3>
        <SourceList entries={data.items.map(source => ({ source, snapshot: data.snapshot }))} />
      </>}
    </section>}
  </>
}

function isPending(explanation: Explanation) {
  return explanation.status === 'queued' || explanation.status === 'running'
}

function openCitation(id: string) {
  const source = document.getElementById(id)
  if (source) {
    const details = source.querySelector('details')
    if (details) details.open = true
    source.scrollIntoView({ block: 'nearest' })
    source.focus({ preventScroll: true })
  }
}

type CitationContext = { sources: SourceEntry[], anchorPrefix: string }

function CitationLinks({ ids, sources, anchorPrefix }: CitationContext & { ids: string[] }) {
  return <div className="knowledge-citations">
    {[...new Set(ids)].map(citation => {
      const index = sources.findIndex(entry => entry.source.id === citation)
      if (index === -1) return null
      const id = anchorPrefix + '-' + index
      return <a key={citation} className="knowledge-citation" href={'#' + id}
        aria-label={'근거 ' + (index + 1) + ' ' + sources[index].source.title} onClick={event => {
          event.preventDefault()
          openCitation(id)
        }}>[{index + 1}]</a>
    })}
  </div>
}

function CitedGuidance({ title, paragraphs, sources, anchorPrefix }: CitationContext & { title: string, paragraphs: CitedParagraph[] }) {
  return <div className="knowledge-answer">
    <h3>{title}</h3>
    {paragraphs.map((paragraph, index) => <div key={index}>
      <p className="knowledge-text">{paragraph.text}</p>
      <CitationLinks ids={paragraph.citation_ids} sources={sources} anchorPrefix={anchorPrefix} />
    </div>)}
  </div>
}

function ExplanationResult({ explanation, sources, anchorPrefix }: {
  explanation: Explanation, sources: SourceEntry[], anchorPrefix: string,
}) {
  switch (explanation.status) {
    case 'queued':
      return <p className="notice" role="status">AI 설명 생성 대기 중입니다.</p>
    case 'running':
      return <p className="notice" role="status">AI가 공식 근거를 바탕으로 설명을 생성하는 중입니다.</p>
    case 'abstained':
      return <p className="notice" role="status">{reasonMessage(explanation.reason_code, '근거가 부족해 설명을 보류했습니다.')}</p>
    case 'failed':
      return <p className="notice error" role="alert">{reasonMessage(explanation.reason_code, 'AI 설명 생성에 실패했습니다.')}</p>
    case 'unknown_outcome':
      return <p className="notice error" role="alert">외부 AI 요청의 결과를 확인할 수 없습니다. {reasonMessage(explanation.reason_code, '')}</p>
    case 'answered':
      return <div className="knowledge-result" aria-live="polite">
        {explanation.paragraphs.length > 0 && <CitedGuidance title="AI 보조 설명" paragraphs={explanation.paragraphs}
          sources={sources} anchorPrefix={anchorPrefix} />}
        {!!explanation.ai_citation_ids?.length && <div className="knowledge-answer">
          <h3>AI가 선택한 참고 근거</h3>
          <CitationLinks ids={explanation.ai_citation_ids} sources={sources} anchorPrefix={anchorPrefix} />
        </div>}
      </div>
  }
}

type ExplanationRequest = { explanation?: Explanation, error?: string }

export function FindingKnowledgePanel({ findingId }: { findingId: string }) {
  const { health } = useWorkspace()
  const [intent, setIntent] = useState<ExplanationIntent>('explain')
  const [submitting, setSubmitting] = useState<ExplanationIntent | null>(null)
  const [requests, setRequests] = useState<Partial<Record<ExplanationIntent, ExplanationRequest>>>({})
  const [retryReadyFor, setRetryReadyFor] = useState<string | null>(null)
  const post = useRef<AbortController | null>(null)
  const anchorPrefix = useId()
  const base = '/findings/' + encodeURIComponent(findingId)
  const { data: knowledge, error: knowledgeError } = useResource<FindingKnowledge>(base + '/knowledge?intent=' + intent)
  const { data: cached, error: cacheError } = useResource<Explanation | null>(base + '/explanations?intent=' + intent)
  const request = requests[intent]
  const started = request?.explanation ?? cached
  const pollPath = started && isPending(started) ? '/explanations/' + encodeURIComponent(started.id) : null
  const { data: polled, error: pollError } = useResource<Explanation>(pollPath, 0, 2000, isPending)
  const explanation = polled ?? started
  const aiConfigured = health?.knowledge?.ai_configured === true
  const aiWorkerUnavailable = health?.knowledge?.ai_worker_ready === false
  const hasGrounding = knowledge?.status === 'ready' && knowledge.sources.length > 0
  const canGenerate = hasGrounding && knowledge.mode === 'hybrid' && !aiWorkerUnavailable
  const retryId = explanation?.status === 'failed' && explanation.can_retry ? explanation.id : null
  const retryDelay = explanation?.retry_after_seconds ?? 0
  const coolingDown = retryId !== null && retryDelay > 0 && retryReadyFor !== retryId

  useEffect(() => () => post.current?.abort(), [])
  useEffect(() => {
    setRetryReadyFor(null)
    if (!retryId || retryDelay <= 0) return
    const timer = setTimeout(() => setRetryReadyFor(retryId), retryDelay * 1000)
    return () => clearTimeout(timer)
  }, [retryId, retryDelay])

  const entries = new Map<string, SourceEntry>()
  for (const source of knowledge?.sources ?? []) {
    entries.set(source.id, { source, snapshot: knowledge?.snapshot ?? null })
  }
  for (const source of explanation?.sources ?? []) {
    entries.set(source.id, { source, snapshot: explanation?.snapshot ?? null })
  }
  const sources = [...entries.values()]
  const verifiedGuidance = knowledge?.verified_guidance ?? explanation?.verified_guidance ?? []
  const earlierGuidance = knowledge?.verified_guidance === undefined && explanation?.snapshot !== knowledge?.snapshot

  async function generate() {
    if (post.current || !aiConfigured || !canGenerate || (explanation && (!retryId || coolingDown))) return
    const controller = new AbortController()
    post.current = controller
    setSubmitting(intent)
    setRequests(current => ({ ...current, [intent]: {} }))
    try {
      const result = await api<Explanation>(base + '/explanations', {
        ...jsonPost(retryId ? { intent, retry: true } : { intent }), signal: controller.signal,
      })
      if (!controller.signal.aborted) setRequests(current => ({ ...current, [intent]: { explanation: result } }))
    } catch (error) {
      if (!controller.signal.aborted) {
        const message = error instanceof Error ? error.message : 'AI 설명 요청 상태를 확인할 수 없습니다.'
        setRequests(current => ({ ...current, [intent]: { error: message } }))
      }
    } finally {
      post.current = null
      if (!controller.signal.aborted) setSubmitting(null)
    }
  }

  return <section className="card padded knowledge-panel" aria-labelledby="finding-knowledge-heading">
    <div className="card-heading">
      <div className="knowledge-heading">
        <span className="tile"><Sparkles size={20} aria-hidden="true" /></span>
        <h2 id="finding-knowledge-heading">AI 설명과 공식 근거</h2>
      </div>
      {!aiConfigured && <span className="pill neutral">AI 설명 미연결</span>}
    </div>
    <div className="actions" role="group" aria-label="AI 설명 유형">
      {intents.map(([value, label]) => <button key={value} type="button"
        className={'button ' + (value === intent ? 'primary' : 'secondary')}
        aria-pressed={value === intent} onClick={() => setIntent(value)}>{label}</button>)}
    </div>
    {aiConfigured && (!explanation || retryId) && <div>
      <button className="button secondary" type="button" onClick={() => void generate()}
        disabled={!canGenerate || coolingDown || (cached === undefined && !cacheError) || submitting !== null}>
        {submitting === intent ? '요청 중…' : coolingDown ? '재요청 대기 중' : retryId ? 'AI 설명 다시 요청' : 'AI 설명 생성'}
      </button>
    </div>}
    {aiConfigured && hasGrounding && knowledge.mode !== 'hybrid' && <p className="notice" role="status">
      {reasonMessage('EMBEDDING_UNAVAILABLE', '')}
    </p>}
    {aiConfigured && aiWorkerUnavailable && <p className="notice" role="status">{reasonMessage('AI_WORKER_UNAVAILABLE', '')}</p>}
    {cacheError && <p className="notice error" role="alert">저장된 설명을 확인할 수 없습니다. {cacheError}</p>}
    {request?.error && <p className="notice error" role="alert">{request.error}</p>}
    {pollError && <p className="notice error" role="alert">{pollError}</p>}
    {verifiedGuidance.length > 0 && <CitedGuidance title={earlierGuidance ? '이전 스냅샷의 검토된 안내' : '검토된 안내'} paragraphs={verifiedGuidance}
      sources={sources} anchorPrefix={anchorPrefix} />}
    {explanation && <ExplanationResult explanation={explanation} sources={sources} anchorPrefix={anchorPrefix} />}
    <div className="card-heading knowledge-subheading">
      <h3><BookOpen size={17} aria-hidden="true" /> 공식 근거</h3>
      {knowledge && <span className="pill neutral">{modes[knowledge.mode]}</span>}
    </div>
    {knowledgeError && <p className="notice error" role="alert">{knowledgeError}</p>}
    {!knowledge && !knowledgeError && <p className="muted" role="status">공식 근거를 불러오는 중입니다.</p>}
    {knowledge?.status === 'abstained' && <p className="notice" role="status">
      {reasonMessage(knowledge.reason_code, '이 설명에 연결된 공식 근거가 없습니다.')}
    </p>}
    {sources.length > 0 && <SourceList entries={sources} anchorPrefix={anchorPrefix} />}
  </section>
}
