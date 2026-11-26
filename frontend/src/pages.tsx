import { useState } from 'react'
import { GrantLink } from './grant-link'
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import {
  ArrowLeft, ArrowRight, ArrowUpRight, FileJson, FileUp, Fingerprint,
  Globe2, History, ListChecks, LockKeyhole, ScanLine, Shield, ShieldCheck, Timer,
} from 'lucide-react'
import { api, jsonPost, type Environment, type Finding, type FindingDetail, type LoginEvent, type Project, type Run, type RunActivity, type Severity } from './api'
import { TopicLinks } from './focus-page'
import { FindingKnowledgePanel } from './knowledge'
import { ExampleCard, ExampleHarDownload } from './example'
import { useAction, useResource } from './resource'
import { CaseDetail, ComparisonReturn, reasonText, RunOverview, RunSupplement, runTitle, VerificationBadge } from './run-workflow'
import type { RunCase } from './workflow-api'
import { CardTitle, Empty, Notice, Title } from './ui'
import { useWorkspace } from './workspace'
import registry from '../../config/rule-registry.json'

const environments = { production: '운영 중', test: '테스트용', unknown: '모름' }
const states = { queued: '대기 중', running: '실행 중', completed: '완료', partial: '일부 완료', failed: '실패', cancelled: '취소됨' }
const stages: Record<string, string> = {
  queued: '대기열', starting: '실행기 시작', importing: 'HAR 가져오기', scanning: '검사 실행', collecting: '결과 수집', finished: '작업 종료',
  discovery: '페이지·입력 발견', discovering: '페이지·입력 발견', verifying: '대상 계정 확인',
  browser: '브라우저 기록 수집', comparing: '기준 검사와 비교',
}
const severities = { high: '높음', medium: '중간', low: '낮음', informational: '정보' }
const time = (value: string) => new Intl.DateTimeFormat('ko-KR', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value))
const active = (run: Run) => run.state === 'queued' || run.state === 'running'
const runListActive = (runs: Run[]) => runs.some(active)
const MAX_FILE = 25 * 1024 * 1024

function emptyFindingMessage(run: Run, filtered: boolean) {
  if (run.state === 'failed') return '검사에 실패했습니다. 완료된 검사 결과가 없습니다.'
  if (run.state === 'cancelled') return '취소된 작업입니다. 완료된 검사 결과가 없습니다.'
  if (filtered) return '선택한 위험도에 해당하는 결과가 없습니다.'
  if (run.state === 'partial') return '완료한 범위에 표시할 경고가 없습니다. 확인하지 못한 범위는 작업 상세에서 볼 수 있습니다.'
  if (run.kind === 'discover') return '발견한 페이지와 입력은 프로젝트의 온라인 검사 설정에서 확인할 수 있습니다.'
  if (run.kind === 'verify_actor') return '대상 계정 확인 결과는 검사 케이스와 프로젝트 설정에서 볼 수 있습니다.'
  if (run.kind && run.kind !== 'har') return '완료한 검사 범위에서 표시할 경고가 없습니다.'
  return '분석한 HAR 기록에서 지원 규칙의 경고가 발견되지 않았습니다.'
}

function RunBadge({ state }: { state: Run['state'] }) {
  return <span className={'pill status-' + state}><span className="dot" />{states[state]}</span>
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={'pill severity-' + severity}><span className="dot" />{severities[severity]}</span>
}

export function ProjectsPage() {
  const navigate = useNavigate()
  const { data: projects, error } = useResource<Project[]>('/projects')
  const [url, setUrl] = useState('')
  const [environment, setEnvironment] = useState<Environment>('unknown')
  const [authorized, setAuthorized] = useState(false)
  const registration = useAction()
  return <>
    <Title label="" title="무엇을 점검할까요?" description="지금 가지고 있는 자료로 시작하세요." />
    <nav className="topic-links start-links" aria-label="시작 방법">
      <a href="#site-register" onClick={() => { requestAnimationFrame(() => document.getElementById('url')?.focus()) }}><Globe2 /><div><strong>사이트 주소로 시작</strong><small>사이트 등록과 검사 이력</small></div></a>
      <Link to="/focus/sql"><FileJson /><div><strong>코드·기록으로 시작</strong><small>SQL · XSS · 접근 권한</small></div></Link>
      <a href="#example"><ScanLine /><div><strong>예시로 둘러보기</strong><small>준비된 시험 자료로 체험</small></div></a>
    </nav>
    <div className="columns">
      <section className="card padded" id="site-register">
        <CardTitle icon={Globe2} title="사이트 등록" description="주소를 등록한 뒤 브라우저가 저장한 요청·응답 기록(HAR)을 가져올 수 있습니다." />
        <form onSubmit={event => {
          event.preventDefault()
          void registration.run(() => api<Project>('/projects', jsonPost({ url: url.trim(), environment, confirm_authorized: authorized })),
            project => navigate('/projects/' + project.id + '/setup'))
        }}>
          <label htmlFor="url">사이트 URL</label>
          <div className="input-icon"><Globe2 size={17} /><input id="url" type="url" value={url}
            placeholder="https://example.com" onChange={event => setUrl(event.target.value)} required /></div>
          <fieldset><legend>사이트 환경</legend><div className="choices">
            {(Object.entries(environments) as [Environment, string][]).map(([value, name]) => <label key={value}>
              <input type="radio" name="environment" value={value} checked={environment === value}
                onChange={() => setEnvironment(value)} />{name}</label>)}
          </div></fieldset>
          <p className="muted">선택한 환경은 프로젝트와 분석 이력에 표시됩니다.</p>
          <label className="checkbox"><input type="checkbox" checked={authorized}
            onChange={event => setAuthorized(event.target.checked)} required />
            <span>이 사이트의 소유자이거나 검사 권한을 받았습니다.</span>
          </label>
          {registration.error && <Notice error>{registration.error}</Notice>}
          <button className="button primary" disabled={registration.busy}>{registration.busy ? '등록 중…' : '사이트 등록'}<ArrowRight size={17} /></button>
        </form>
      </section>
      <section className="card padded">
        <CardTitle icon={ListChecks} title="등록된 사이트" description="사이트를 선택해 이전 결과를 열거나 새 검사를 시작하세요." />
        {error && <Notice error>{error}</Notice>}
        {!projects && !error && <p className="muted" role="status">불러오는 중…</p>}
        {projects?.length === 0 && <Empty icon={Globe2} title="등록된 사이트가 없습니다" text="사이트를 등록하면 이곳에서 이전 검사와 결과를 열 수 있습니다." />}
        {!!projects?.length && <div className="items">
          {projects.map(project => <div key={project.id} className="recent-site"><Link className="item" to={'/projects/' + project.id + '/setup'}>
            <span className="tile small"><Globe2 size={17} /></span><div><strong>{project.origin}</strong><small>{project.url}</small></div>
            <span className="pill neutral">{project.is_example ? '내장 예제' : environments[project.reviewed_environment ?? project.environment]}</span><ArrowRight size={17} /></Link>
            {project.last_run_id && project.last_state && <Link className="inline-link" to={'/runs/' + project.last_run_id}>최근 작업 · {runTitle(project.last_kind)} · {states[project.last_state]}</Link>}</div>)}
        </div>}
      </section>
    </div>
    <div id="example"><ExampleCard /></div>
  </>
}

export function ProjectPage() {
  const { id } = useParams()
  return id ? <ProjectSetup key={id} id={id} /> : <Notice error>프로젝트를 찾을 수 없습니다.</Notice>
}

function ProjectSetup({ id }: { id: string }) {
  const { health, session } = useWorkspace()
  const navigate = useNavigate()
  const [refresh, setRefresh] = useState(0)
  const { data: project, error } = useResource<Project>('/projects/' + id, refresh)
  const review = useAction()
  const [reviewSaved, setReviewSaved] = useState(false)
  const [historyPage, setHistoryPage] = useState(0)
  const { data: runs, error: historyError } = useResource<Run[]>(
    '/projects/' + id + '/runs?limit=20&offset=' + historyPage * 20, 0, 2000, runListActive)
  const [selection, setSelection] = useState<{ file: File, key: string }>()
  const upload = useAction()
  if (error) return <Notice error>{error}</Notice>
  if (!project) return <p className="muted" role="status">프로젝트를 불러오는 중…</p>
  return <>
    <Link className="back" to="/projects"><ArrowLeft size={16} /> 프로젝트</Link>
    <Title label="PROJECT SETUP" title={project.origin} description="사이트 범위와 검사 작업을 관리합니다."
      aside={<span className="pill neutral">{project.is_example ? '내장 예제' : environments[project.reviewed_environment ?? project.environment]}</span>} />
    {!project.is_example && <details id="environment-review" className="card padded coverage-details"><summary>등록 환경과 검사 권한 재확인</summary>
      {project.reviewed_environment && project.reviewed_environment !== project.environment && <Notice>확인한 환경은 {environments[project.reviewed_environment]}이며 현재 실행 범위는 {environments[project.environment]}입니다. 실행 범위 변경은 운영자에게 요청하세요.</Notice>}
      <form key={project.revision} onSubmit={e => {
        e.preventDefault()
        const fields = new FormData(e.currentTarget)
        void review.run(() => api('/projects/' + id + '/environment', { ...jsonPost({ environment: fields.get('environment'),
          confirm_authorized: fields.has('authorized'), revision: project.revision }), method: 'PATCH' }),
          () => { setReviewSaved(true); setRefresh(n => n+1) })
      }}>
        <label>확인한 환경 <select name="environment" defaultValue={project.reviewed_environment ?? project.environment}>{Object.entries(environments).map(([k,v]) => <option value={k} key={k}>{v}</option>)}</select></label>
        <label className="checkbox"><input type="checkbox" name="authorized" required />현재 환경과 이 사이트의 검사 권한을 다시 확인했습니다.</label>
        <small>지금 확인한 운영 환경을 등록 정보에 반영합니다.</small>
        {!session.scan_authorized && <GrantLink />}
        <button className="button secondary" disabled={!session.scan_authorized || review.busy}>확인한 환경 저장</button>
        {review.error && <Notice error>{review.error}</Notice>}
      </form>{reviewSaved && <Notice>등록 환경을 저장했습니다.</Notice>}</details>}
    <div className="columns">
      <section className="card padded">
        <CardTitle icon={FileUp} title="HAR 파일 가져오기" description="브라우저에서 내보낸 HAR 1.2 JSON 파일을 선택하세요." />
        <details className="coverage-details"><summary>HAR 만드는 법</summary><ol><li>Chrome 개발자 도구에서 Network(네트워크)를 열고 기록을 시작합니다.</li>
          <li>확인할 화면을 사용해 요청과 응답을 기록합니다.</li><li>네트워크 목록에서 정제된 HAR로 내보낸 뒤 아래에서 파일을 선택합니다.</li></ol></details>
        {project.is_example && <><div className="actions"><ExampleHarDownload /></div><p>내려받은 sitelens-example.har를 아래에서 선택하고 분석 시작을 누르세요.</p></>}
        <form onSubmit={event => {
          event.preventDefault()
          if (!selection || !health?.har_ready || !session.scan_authorized) return
          void upload.run(() => api<{ id: string }>('/projects/' + id + '/har-import', {
            method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': selection.key }, body: selection.file,
          }), result => navigate('/runs/' + result.id))
        }}>
          <label className="file-picker"><FileJson size={24} /><strong>{selection?.file.name ?? 'HAR 파일 선택'}</strong>
            <span>최대 25 MiB · 항목 2,000개</span>
            <input aria-label="HAR 파일 선택" type="file" accept=".har,.json,application/json" onChange={event => {
              const file = event.target.files?.[0]
              const tooLarge = !!file && file.size > MAX_FILE
              upload.setError(tooLarge ? 'HAR 파일은 25 MiB 이하여야 합니다.' : '')
              setSelection(file && !tooLarge ? { file, key: crypto.randomUUID() } : undefined)
            }} />
          </label>
          <p className="muted">정제한 HAR에는 쿠키 관련 헤더가 빠질 수 있습니다. 쿠키 경고가 없더라도 해당 설정을 확인한 것으로 볼 수 없습니다.</p>
          {!health?.har_ready && <Notice>분석하려면 격리된 ZAP 이미지와 SiteLens 워커가 필요합니다.</Notice>}
          {!session.scan_authorized && <Notice>분석하려면 공용 키가 필요합니다. <GrantLink /></Notice>}
          {upload.error && <Notice error>{upload.error}</Notice>}
          <button className="button primary" disabled={!selection || !health?.har_ready || !session.scan_authorized || upload.busy}>
            {upload.busy ? '가져오는 중…' : '분석 시작'} <ArrowRight size={16} /></button>
        </form>
      </section>
      <section className="card padded">
        <CardTitle icon={LockKeyhole} title="검사 범위" description="등록할 때 확인한 사이트와 환경입니다." />
        <dl className="facts">
          <dt>시작 URL</dt><dd>{project.url}</dd><dt>허용 출처</dt><dd>{project.origin}</dd>
          <dt>환경</dt><dd>{environments[project.reviewed_environment ?? project.environment]}</dd>
          <dt>분석 모드</dt><dd>오프라인 패시브</dd>
        </dl>
      </section>
    </div>
    <section className="card padded">
      <CardTitle icon={Timer} title="검사 작업 이력" description="이 사이트의 분석 작업과 결과를 볼 수 있습니다." />
      {historyError && <Notice error>{historyError}</Notice>}
      {!runs && !historyError && <p className="muted" role="status">검사 작업을 불러오는 중…</p>}
      {runs?.length === 0 && <Empty icon={ScanLine} title="이 페이지에 검사 작업이 없습니다" text="작업을 시작하면 여기에 표시됩니다." />}
      {!!runs?.length && <div className="items">{runs.map(run => <Link className="item" key={run.id} to={'/runs/' + run.id}>
        <span className="tile small"><FileJson size={17} /></span>
        <div><strong>{runTitle(run.kind)}</strong><small>{time(run.created_at)} · 발견 {run.finding_count ?? 0}건</small></div>
        <RunBadge state={run.state} /><ArrowRight size={17} />
      </Link>)}</div>}
      {(historyPage > 0 || runs?.length === 20) && <div className="pager">
        <button className="button secondary" onClick={() => setHistoryPage(historyPage - 1)} disabled={!historyPage}>이전 작업</button>
        <button className="button secondary" onClick={() => setHistoryPage(historyPage + 1)} disabled={runs?.length !== 20}>다음 작업</button>
      </div>}
    </section>
  </>
}

type FindingList = { items: Finding[], next_cursor: string | null }
type FindingGroup = Pick<Finding, 'id' | 'title' | 'alert_ref' | 'severity' | 'verification'> & { count: number }

export function RunPage() {
  const { id } = useParams()
  const { search } = useLocation()
  return id ? <RunDetail key={id + search} id={id} /> : <Notice error>검사 작업을 찾을 수 없습니다.</Notice>
}

function RunDetail({ id }: { id: string }) {
  const [refresh, setRefresh] = useState(0)
  const { data: run, error } = useResource<Run>('/runs/' + id, refresh, 2000, active)
  const [filter, setFilter] = useState<Severity | ''>('')
  const [urlParams, setUrlParams] = useSearchParams()
  const groupId = urlParams.get('group')
  const view = groupId || urlParams.get('view') === 'entries' ? 'entries' : 'groups'
  const backState = { search: urlParams.toString() }
  function setView(next: 'groups' | 'entries', group?: string) {
    setUrlParams(group ? { group } : next === 'entries' ? { view: 'entries' } : {})
  }
  const [pages, setPages] = useState([''])
  const cancel = useAction()
  const params = new URLSearchParams({ limit: '25', cursor: pages.at(-1) ?? '' })
  if (filter) params.set('severity', filter)
  if (groupId) params.set('group', groupId)
  const query = '/runs/' + id + '/findings?' + params
  const terminal = !!run && !active(run)
  const { data: findings, error: listError } = useResource<FindingList>(terminal && view === 'entries' ? query : null)
  const { data: groups, error: groupError } = useResource<FindingGroup[]>(terminal ? '/runs/' + id + '/finding-groups' : null)
  const visibleGroups = view === 'groups' ? groups?.filter(item => !filter || item.severity === filter) : undefined
  const selectedGroup = groups?.find(item => item.id === groupId)
  const casePath = run?.kind && run.kind !== 'har' ? '/runs/' + id + '/cases' : null
  const { data: cases, error: caseError } = useResource<RunCase[]>(casePath, 0, terminal ? 0 : 2000)
  if (error) return <Notice error>{error}</Notice>
  if (!run) return <p className="muted" role="status">검사 결과를 불러오는 중…</p>
  const coverage = run.coverage
  const har = !run.kind || run.kind === 'har'
  const online = coverage.online
  const projectPath = '/projects/' + run.project_id + '/setup'
  return <>
    <ComparisonReturn />
    <Link className="back" to={projectPath}><ArrowLeft size={16} /> 프로젝트 상세</Link>
    <Title label="SCAN RUN" title={runTitle(run.kind) + ' 결과'} description={coverage.origin + ' · ' + time(run.created_at)}
      aside={<RunBadge state={run.state} />} />
    {coverage.example && <Notice>{coverage.example === 'fixed' ? '수정 후 내장 예제' : '취약 상태 내장 예제'} · 합성 데이터로 실행한 결과입니다.</Notice>}
    {run.kind === 'retest' && run.baseline_run_id && terminal && (run.state === 'completed' || run.state === 'partial') &&
      <Link className="button secondary" to={'/runs/' + id + '/compare'}>기준 검사와 비교 <ArrowRight size={16} /></Link>}
    <RunOverview run={run} groupCount={groups?.length} cases={cases} caseError={caseError} />
    <section className="card padded">
      <details className="coverage-details"><summary>수집 범위와 엔진 기록</summary>
      {!har && <>
        <div className="stats"><div><span>발견 페이지</span><strong>{online?.pages ?? '미수집'}</strong></div>
          <div><span>요청</span><strong>{online?.requests ?? '미수집'}</strong></div>
          <div><span>발견 입력</span><strong>{online?.inputs ?? '미수집'}</strong></div></div>
        {typeof online?.blocked === 'number' && <p className="muted">범위·정책으로 차단 {online.blocked}건</p>}
        {(online?.truncated || online?.complete === false) && <Notice>온라인 기록의 일부를 수집하지 못했습니다.</Notice>}
        {online?.reason_codes?.map(code => <Notice key={code}>{reasonText(code)}</Notice>)}
      </>}
      {(har || coverage.total > 0) && <><div className="stats"><div><span>HAR 항목</span><strong>{coverage.total}</strong></div>
        <div><span>ZAP 가져오기</span><strong>{coverage.imported} / {coverage.included}</strong></div>
        <div><span>발견 결과</span><strong>{run.finding_count ?? 0}</strong></div></div>
        <p className="muted">다른 출처 {coverage.out_of_scope}건 · 유효하지 않은 항목 {coverage.invalid}건 · 크기 초과 {coverage.oversized}건 · 본문 불완전 {coverage.missing_body}건</p>
      </>}
      {coverage.cookie_header_coverage && <p className="muted">Set-Cookie를 기록한 응답 {coverage.set_cookie_header_count ?? 0}건 · 원래 헤더가 모두 포함되었는지 확인할 수 없습니다.</p>}
      {(coverage.unlinked_alerts > 0 || coverage.unknown_variants > 0 || !!coverage.out_of_profile_alerts) &&
        <p className="muted">증거 미연결 {coverage.unlinked_alerts}건 · 미등록 경고 유형 {coverage.unknown_variants}건 · 검사군 밖 경고 {coverage.out_of_profile_alerts ?? 0}건</p>}
      {coverage.import_error && <Notice error>ZAP에서 HAR 기록을 가져오는 중 오류가 발생했습니다.</Notice>}
      {coverage.pagination_incomplete && <Notice error>ZAP 경고 목록을 끝까지 수집하지 못했습니다. 발견 건수가 실제 경고 수보다 적을 수 있습니다.</Notice>}
      </details>
      {active(run) && <div className="actions"><Notice>{run.cancel_requested ? '취소 요청을 처리하는 중입니다.' : stages[run.stage] ?? run.stage}</Notice>
        <button className="button secondary" disabled={cancel.busy || run.cancel_requested} onClick={() => {
          void cancel.run(() => api('/runs/' + id + '/cancel', { method: 'POST' }), () => setRefresh(value => value + 1))
        }}>검사 취소</button></div>}
      {cancel.error && <Notice error>{cancel.error}</Notice>}
      {run.state === 'partial' && <Notice>작업을 일부 완료했습니다. {reasonText(run.reason_code ?? 'INCOMPLETE_COVERAGE')}</Notice>}
      {run.state === 'failed' && <Notice error>작업을 완료하지 못했습니다. {reasonText(run.reason_code ?? 'ENGINE_FAILURE')}</Notice>}
      {run.reason_code && <details className="coverage-details"><summary>운영자에게 전달할 상태 코드</summary><code>{run.reason_code}</code></details>}
      {run.state === 'cancelled' && <Notice>검사가 취소되었습니다.</Notice>}
    </section>
    <section className="card padded">
      <div className="card-heading"><CardTitle icon={ListChecks} title="발견 결과" description="위험도와 증거에 따른 판정을 확인합니다." />
        <label className="filter">위험도<select disabled={!!groupId} value={filter} onChange={event => {
          setFilter(event.target.value as Severity | '')
          setPages([''])
        }}><option value="">전체</option>{Object.entries(severities).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
      </div>
      <div className="actions focus-filters" role="group" aria-label="결과 보기 방식">
        <button className="button secondary" aria-pressed={view === 'groups'} onClick={() => setView('groups')}>경고 유형별</button>
        <button className="button secondary" aria-pressed={view === 'entries' && !groupId} onClick={() => setView('entries')}>개별 증거</button>
      </div>
      {groupId && <div className="group-context"><strong>{selectedGroup ? selectedGroup.title + ' · ' + selectedGroup.count + '건' : '선택한 그룹의 증거'}</strong>
        <button className="button secondary" onClick={() => setView('groups')}>경고 그룹으로 돌아가기</button></div>}
      {(listError || groupError) && <Notice error>{listError || groupError}</Notice>}
      {(!terminal || (!(view === 'groups' ? groups : findings) && !listError && !groupError)) && <p className="muted" role="status">{terminal ? '발견 결과를 불러오는 중…' : '검사가 종료되면 결과가 표시됩니다.'}</p>}
      {visibleGroups?.length === 0 && <Empty icon={Shield} title="표시할 결과가 없습니다" text={emptyFindingMessage(run, Boolean(filter))} />}
      {!!visibleGroups?.length && <>
        <p className="muted">같은 유형·위험도·판정의 경고를 묶었습니다. 위험도가 높은 순서로 대표 증거를 볼 수 있습니다.</p>
        <ul className="focus-results">{visibleGroups.map(item => <li key={item.id}>
          <div><SeverityBadge severity={item.severity} /><VerificationBadge value={item.verification} /><small>{item.count}건 · {item.alert_ref}</small></div>
          <Link className="inline-link" to={'/findings/' + item.id}>{item.title} · 대표 증거 <ArrowRight size={15} /></Link>
          <button className="button secondary" onClick={() => setView('entries', item.id)}>해당 {item.count}건 보기</button>
        </li>)}</ul>
      </>}
      {findings?.items.length === 0 && <Empty icon={Shield} title="표시할 결과가 없습니다" text={emptyFindingMessage(run, Boolean(filter))} />}
      {!!findings?.items.length && <div className="table-wrap"><table className="findings-table">
        <thead><tr><th>검사 결과</th><th>위험도</th><th>판정</th><th>증거 항목</th><th><span className="sr-only">상세</span></th></tr></thead>
        <tbody>{findings.items.map(row => <tr key={row.id}>
          <td><Link state={backState} to={'/findings/' + row.id}>{row.title}</Link><small>{row.group} · {row.alert_ref}</small></td>
          <td><SeverityBadge severity={row.severity} /></td>
          <td><VerificationBadge value={row.verification} /></td>
          <td><span className="mono">{row.entry_index != null ? '#' + row.entry_index : '상세에서 확인'} {row.path}</span></td>
          <td><Link state={backState} aria-label={row.title + ' 상세 보기'} to={'/findings/' + row.id}><ArrowUpRight size={17} /></Link></td>
        </tr>)}</tbody>
      </table></div>}
      {view === 'entries' && (pages.length > 1 || findings?.next_cursor) && <div className="pager">
        <button className="button secondary" disabled={pages.length < 2} onClick={() => setPages(pages.slice(0, -1))}>이전</button>
        <button className="button secondary" disabled={!findings?.next_cursor} onClick={() => {
          if (findings?.next_cursor) setPages([...pages, findings.next_cursor])
        }}>다음</button></div>}
    </section>
    <RunSupplement run={run} cases={cases} caseError={caseError} />
  </>
}

export function FindingPage() {
  const previous = useLocation().state?.search
  const backSearch = typeof previous === 'string' && /^(group=[a-zA-Z0-9_-]+|view=entries)$/.test(previous) ? '?' + previous : ''
  const { id } = useParams()
  const { data: finding, error } = useResource<FindingDetail>('/findings/' + id)
  const { data: run } = useResource<Run>(finding ? '/runs/' + finding.run_id : null)
  if (error) return <Notice error>{error}</Notice>
  if (!finding) return <p className="muted" role="status">증거를 불러오는 중…</p>
  const evidence = finding.evidence
  const engine = finding.engine
  const zapFinding = /^[0-9]+$/.test(finding.plugin_id)
  return <>
    <ComparisonReturn />
    <Link className="back" to={'/runs/' + finding.run_id + backSearch}><ArrowLeft size={16} /> 검사 결과</Link>
    <Title label="FINDING DETAILS" title={finding.title}
      description={finding.group + ' · ' + (zapFinding ? 'ZAP ' + finding.plugin_id + ' · ' + finding.alert_ref : finding.plugin_id)}
      aside={<div className="actions"><SeverityBadge severity={finding.severity} />
        <VerificationBadge value={finding.verification} /></div>} />
    {zapFinding && !finding.known_variant && <Notice>미등록 경고 유형입니다. 규칙별 해석을 보류합니다.</Notice>}
    {finding.case && <section className="card padded">
      <CardTitle icon={Fingerprint} title={finding.case.kind === 'authz' ? 'SiteLens A/B 권한 비교' : 'SiteLens 관찰 결과'} description="이번 판정에 사용한 대조 기록입니다." />
      <CaseDetail item={finding.case} />
    </section>}
    {evidence && <div className="columns">
      <section className="card padded">
        <CardTitle icon={Fingerprint} title="요청·응답 증거" description={evidence.source === 'user_supplied' || run?.kind === 'har' ? '사용자 제공 HAR에서 가져온 마스킹 요약입니다.' : '검사에 연결된 요청·응답의 마스킹 요약입니다.'} />
        <dl className="facts"><dt>HAR 항목</dt><dd>#{evidence.entry_index}</dd>
          <dt>요청</dt><dd><code>{evidence.method} {evidence.origin}{evidence.path}</code>{evidence.query_present ? ' · 쿼리 마스킹' : ''}</dd>
          <dt>경로 식별값</dt><dd><code>{evidence.path_tag}</code></dd>
          <dt>응답 상태</dt><dd>HTTP {evidence.status}</dd>
          <dt>수집 시각</dt><dd>{time(evidence.captured_at)}</dd>
          <dt>응답 본문</dt><dd>{evidence.body_bytes} bytes · {evidence.body_complete ? '기록 확인' : '불완전'}</dd>
          {zapFinding && finding.message_id && <><dt>ZAP 메시지</dt><dd>#{finding.message_id}</dd></>}
        </dl>
        <h3>응답 헤더 요약</h3>
        {Object.keys(evidence.response_headers).length ? <dl className="facts compact">
          {Object.entries(evidence.response_headers).map(([name, header]) => <div className="fact-row" key={name}>
            <dt><code>{name}</code></dt><dd>{header.values?.join(', ') || '값 마스킹'} · {header.count}개</dd></div>)}
        </dl> : <p className="muted">표시할 보안 관련 응답 헤더가 없습니다.</p>}
        {evidence.set_cookie_attributes.length > 0 && <><h3>Set-Cookie 속성</h3><ul className="cookie-list">
          {evidence.set_cookie_attributes.map((cookie, index) => <li key={index}>쿠키 {index + 1} · Secure {cookie.secure ? '있음' : '없음'} · HttpOnly {cookie.http_only ? '있음' : '없음'} · SameSite {cookie.same_site ?? '없음'}</li>)}
        </ul></>}
      </section>
      <section className="card padded">
        <CardTitle icon={ShieldCheck} title="규칙 및 무결성" description="결과를 생성한 엔진과 증거 식별값입니다." />
        <dl className="facts vertical">{engine && <><dt>{zapFinding ? '판정 엔진' : '함께 사용한 HTTP 응답 분석기'}</dt><dd>ZAP {engine.core} / pscanrules {engine.pscanrules}</dd>
          <dt>검사 임계값</dt><dd>{engine.threshold}</dd></>}
          <dt>경고 신뢰도</dt><dd>{finding.confidence}</dd>
        </dl>
        <details className="coverage-details"><summary>증거 무결성 · 식별값 보기</summary><dl className="facts vertical">
          <dt>HAR 항목 SHA-256</dt><dd><code>{evidence.entry_sha256}</code></dd>
          <dt>분석 사본 SHA-256</dt><dd><code>{evidence.analysis_sha256}</code></dd>
          {evidence.body_sha256 && <><dt>응답 본문 SHA-256</dt><dd><code>{evidence.body_sha256}</code></dd></>}
          {finding.matched_text_sha256 && <><dt>ZAP 일치 증거 SHA-256</dt><dd><code>{finding.matched_text_sha256}</code></dd></>}
          {engine && <><dt>엔진 잠금 SHA-256</dt><dd><code>{engine.lock_sha256}</code></dd></>}
        </dl></details>
      </section>
    </div>}
    {!evidence && !finding.case && <Notice>연결된 요청·응답 증거가 없습니다.</Notice>}
    <FindingKnowledgePanel key={finding.id} findingId={finding.id} />
  </>
}

const activityPageSize = 25
const activityTime = new Intl.DateTimeFormat('ko-KR', { dateStyle: 'medium', timeStyle: 'medium' })
const loginLabels = {
  login_success: { text: '로그인 성공', style: 'green' },
  login_failure: { text: '로그인 실패', style: 'status-failed' },
  logout: { text: '로그아웃', style: 'neutral' },
}

export function ActivityPage() {
  const { session } = useWorkspace()
  const [view, setView] = useState<'logins' | 'runs'>('runs')
  const [page, setPage] = useState(0)
  const { data, error } = useResource<{ items: (LoginEvent | RunActivity)[], has_more: boolean }>(
    '/activity/' + view + '?limit=' + activityPageSize + '&offset=' + page * activityPageSize, 0, page === 0 ? 8000 : 0)
  const isLogin = view === 'logins'
  return <>
    <Title label="ACTIVITY" title="활동 기록" description={session.user.role === 'admin' ? '워크스페이스의 로그인과 검사 작업 기록을 확인합니다.' : '내 계정의 로그인과 검사 작업 기록을 확인합니다.'} />
    <div className="actions" role="group" aria-label="활동 기록 유형">
      {([['logins', '로그인 기록'], ['runs', '검사 기록']] as const).map(([value, label]) =>
        <button key={value} className={'button ' + (view === value ? 'primary' : 'secondary')}
          aria-pressed={view === value} onClick={() => { setView(value); setPage(0) }}>{label}</button>)}
    </div>
    <section className="card padded">
      <CardTitle icon={isLogin ? LockKeyhole : History} title={isLogin ? '로그인 기록' : '검사 기록'}
        description={isLogin ? '최근 로그인 성공·실패와 로그아웃을 시간순으로 표시합니다.' : '사이트별 작업 상태와 발견 건수를 확인합니다.'} />
      {error && <Notice error>{error}</Notice>}
      {!data && !error && <p className="muted" role="status">기록을 불러오는 중…</p>}
      {data?.items.length === 0 && <Empty icon={History} title="기록이 없습니다" text="이 페이지에 표시할 활동이 없습니다." />}
      {!!data?.items.length && <ul className="activity-items">
        {data.items.map(item => {
          if (!('origin' in item)) {
            const label = loginLabels[item.kind]
            return <li className="item" key={item.id}>
              <span className="tile small"><LockKeyhole size={17} /></span>
              <div><strong>{item.username ?? '계정 인증'}</strong><small>{activityTime.format(new Date(item.created_at))}</small></div>
              <span className={'pill ' + label.style}><span className="dot" />{label.text}</span>
            </li>
          }
          return <li key={item.id}><Link className="item" to={'/runs/' + item.id}>
            <span className="tile small"><FileJson size={17} /></span>
            <div><strong>{item.origin}</strong><small>{runTitle(item.kind)} · 요청 {time(item.created_at)} · 발견 {item.finding_count}건</small>
              {(item.requested_by || item.username) && <small>요청자 {item.requested_by ?? item.username}</small>}
              {item.finished_at && <small>종료 {time(item.finished_at)}</small>}</div>
            <RunBadge state={item.state} /><ArrowRight size={17} />
          </Link></li>
        })}
      </ul>}
      {(page > 0 || data?.has_more) && <div className="pager">
        <button className="button secondary" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
        <button className="button secondary" disabled={!data?.has_more} onClick={() => setPage(page + 1)}>다음</button>
      </div>}
    </section>
  </>
}

export function RulesPage() {
  return <>
    <Title label="" title="검사 규칙" description="코드·권한 기록의 집중 점검과 HTTP 응답을 분석하는 기본 규칙을 확인하세요." />
    <TopicLinks />
    <section className="card padded">
      <CardTitle icon={ShieldCheck} title="HTTP 응답 기본 점검" description={'저장한 응답에서 헤더와 쿠키 등의 설정을 읽습니다. ZAP ' + registry.engine.core + ' · pscanrules ' + registry.engine.addon_version} />
      <div className="rules-grid">{registry.groups.map(group => <div className="rule-item" key={group.id}>
        <span className="tile small"><Shield size={16} /></span><div><strong>{group.name}</strong>
          <small>{group.rules.map(rule => rule.plugin_id).join(' · ')}</small></div>
        <span className="pill neutral">{group.id}</span>
      </div>)}</div>
    </section>
  </>
}
