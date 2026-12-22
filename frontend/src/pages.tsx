import { Triage } from './board'
import { useEffect, useState } from 'react'
import { address } from './har-file'
import { ImportHar, HarReview, LocateEntry, sampleName } from './har-tools'
import { GrantLink } from './grant-link'
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import {
  ArrowLeft, ArrowRight, ArrowUpRight, FileJson, Fingerprint,
  Globe2, History, ListChecks, LockKeyhole, ScanLine, Shield, ShieldCheck, Timer,
} from 'lucide-react'
import { api, jsonPost, type Environment, type Finding, type FindingDetail, type LoginEvent, type Project, type Run, type RunActivity, type Severity } from './api'
import { TopicLinks } from './focus-page'
import { FindingKnowledgePanel } from './knowledge'
import { ExampleCard } from './example'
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
const checks: Record<string, string> = {
  G01: 'HTTPS 사용을 기억하도록 설정했나요? · HTTPS 응답 헤더',
  G02: '스크립트 등 허용할 콘텐츠를 제한했나요? · CSP 응답 헤더',
  G03: '다른 사이트에서 화면을 겹쳐 띄울 수 있나요? · 프레임 정책 헤더',
  G04: '파일 형식을 명시하고 자동 추측을 막았나요? · 콘텐츠 형식 헤더',
  G05: '쿠키를 암호화 연결에만 보내나요? · Set-Cookie',
  G06: '스크립트가 읽지 않아야 할 쿠키를 보호했나요? · Set-Cookie',
  G07: '다른 사이트에서 보낸 요청의 쿠키 사용을 제한했나요? · Set-Cookie',
  G08: '보안 페이지에 일반 HTTP 자료가 섞였나요? · HTTPS 페이지 본문',
  G09: '다른 출처에 응답을 읽을 권한을 너무 넓게 주었나요? · CORS 헤더',
  G10: '오류 화면에 내부 정보가 남았나요? · 오류 응답 본문',
  G11: '서버 제품명이나 버전을 공개하나요? · 응답 헤더',
}
function localHost(host: string) {
  return /(^|\.)localhost$|^127\.|^\[::1\]$/.test(host)
}
function ProjectLabel({project, refresh}:{project:Project,refresh:()=>void}) {
  const action = useAction()
  const [alias, setAlias] = useState(project.alias || '')
  function update(archived:boolean) {
    void action.run(()=>api('/projects/'+project.id+'/label',{...jsonPost({alias:alias.trim(),archived}),method:'PATCH'}),refresh)
  }
  if(project.is_example) return null
  return <details className="coverage-details"><summary>별칭과 보관 설정</summary>
    <label>프로젝트 별칭<input className="field" value={alias} maxLength={60} onChange={e=>setAlias(e.target.value)}/></label>
    <div className="actions"><button className="button secondary" disabled={action.busy} onClick={()=>update(!!project.archived)}>별칭 저장</button>
      <button className="button secondary" disabled={action.busy} onClick={()=>update(!project.archived)}>{project.archived?'목록으로 복원':'보관함으로 이동'}</button></div>
    <small>보관해도 이력은 유지됩니다.</small>
    {action.error && <Notice error>{action.error}</Notice>}
  </details>
}

function emptyFindingTitle(run:Run, filtered:boolean) {
  if (run.state==='failed') return '검사에 실패했습니다'
  if (run.state==='cancelled') return '검사를 취소했습니다'
  if (filtered) return '선택한 위험도에 해당하는 경고가 없습니다'
  if (run.state==='partial') return '확인한 일부 범위에서 경고 0건'
  if (run.kind==='discover' || run.kind==='verify_actor') return '별도 작업 결과를 확인하세요'
  return '분석한 범위에서 경고 0건'
}
function emptyFindingMessage(run: Run, filtered: boolean) {
  if (run.state === 'failed') return '작업 상태의 실패 사유를 확인하고 새 작업을 시작하세요.'
  if (run.state === 'cancelled') return '작업 이력은 남아 있습니다. 다시 확인하려면 새 작업을 시작하세요.'
  if (filtered) return '위험도를 전체로 바꾸면 다른 결과를 볼 수 있습니다.'
  if (run.state === 'partial') return '수집 범위에서 누락 사유를 확인하고 빠진 응답을 다시 기록하세요.'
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
  const [refresh, reload] = useState(0)
  const { data: projects, error } = useResource<Project[]>('/projects',refresh)
  const [alias,setAlias] = useState('')
  const [split,setSplit] = useState(false)
  const [search,searchFor] = useState('')
  const [archive,showArchive] = useState(false)
  const [url, setUrl] = useState('')
  const [environment, setEnvironment] = useState<Environment>('unknown')
  const [authorized, setAuthorized] = useState(false)
  const registration = useAction()
  const parsed = address(url.trim())
  const invalid = !url.trim() ? '' : !parsed ? '입력 예시 · http://localhost:5173 또는 https://example.com · 로그인 정보는 지우세요.'
    : /[?#]/.test(url) ? '등록할 주소에서 ? 쿼리와 # 조각을 지우세요. HAR 안의 요청은 그대로 비교할 수 있습니다.'
    : (/^\d+\.\d+\.\d+\.\d+$|^\[/.test(parsed.hostname) && !localHost(parsed.hostname)) ? 'IP 주소는 내 PC의 루프백 주소만 HAR용으로 등록할 수 있습니다.' : ''
  const duplicate = parsed && !invalid && projects?.find(p=>address(p.url)?.href===parsed.href)
  const recent = projects?.find(p=>!p.archived && !p.is_example)
  const visible = projects?.filter(p=>!!p.archived===archive && ((p.alias||'')+' '+p.url).toLowerCase().includes(search.toLowerCase().trim()))
  const used = duplicate && alias.trim() && projects?.some(p=>address(p.url)?.href===parsed?.href && p.alias===alias.trim())
  const locked = !!invalid || !projects || (!!duplicate && (!split || !alias.trim() || !!used))
  return <>
    <Title label="" title="무엇을 점검할까요?" description="지금 가지고 있는 자료로 시작하세요." />
    <nav className="topic-links start-links" aria-label="시작 방법">
      <a href="#site-register" onClick={() => { requestAnimationFrame(() => document.getElementById('url')?.focus()) }}><Globe2 /><div><strong>브라우저 기록 열기</strong><small>사이트 등록 후 HAR 선택</small></div></a>
      <Link to="/focus/sql"><FileJson /><div><strong>코드·기록으로 시작</strong><small>코드 한 파일 또는 역할별 기록</small></div></Link>
      <a href="#example"><ScanLine /><div><strong>예제 결과 읽기</strong><small>실행 없이 읽는 결과 예시</small></div></a>
    </nav>
    {recent && <section className="card padded review-line resume">
      <div><small>최근 프로젝트</small><h2>{recent.alias || recent.origin}</h2>
        {recent.last_at && <small>{time(recent.last_at)} · {recent.last_state && states[recent.last_state]} · {recent.last_state==='completed'||recent.last_state==='partial' ? '경고 '+recent.last_count+'건' : '결과 미확정'}</small>}</div>
      <div className="actions">{recent.last_run_id && <Link className="button secondary" to={'/runs/'+recent.last_run_id}>최근 결과</Link>}
        <Link className="button primary" to={'/projects/'+recent.id+'/setup'}>새 기록 가져오기</Link></div>
    </section>}
    <div className="columns project-columns">
      <section className="card padded" id="site-register">
        <CardTitle icon={Globe2} title="사이트 등록" description="주소를 등록한 뒤 브라우저가 저장한 요청·응답 기록(HAR)을 가져올 수 있습니다." />
        <form onSubmit={event => {
          event.preventDefault()
          if (locked) return
          void registration.run(() => api<Project>('/projects', jsonPost({ url: parsed?.href, alias:alias.trim(), environment, confirm_authorized: authorized })),
            project => navigate('/projects/' + project.id + '/setup'))
        }}>
          <label htmlFor="url">사이트 URL</label>
          <div className="input-icon"><Globe2 size={17} /><input id="url" type="url" value={url}
            placeholder="https://example.com" onChange={event => {
              setUrl(event.target.value); setSplit(false); registration.setError('')

            }} required /></div>
          {invalid && <Notice error>{invalid}</Notice>}
          {parsed && !invalid && <p className="review-count">HAR 가능 · 기본 출처 {parsed.origin} · 경로 {parsed.pathname}<br/>
            이 버전은 저장한 기록만 분석합니다.</p>}
          {duplicate && <><Notice>같은 주소가 있습니다. <Link to={'/projects/'+duplicate.id+'/setup'}>{duplicate.alias || duplicate.url} 열기</Link>{duplicate.archived && ' · 보관 중'}</Notice>
            <label className="checkbox"><input type="checkbox" checked={split} onChange={e=>setSplit(e.target.checked)}/>새 별칭으로 분리해 등록</label></>}
          {split && used && <Notice error>이 주소에 이미 사용 중인 별칭입니다. 다른 이름을 지정하세요.</Notice>}
          <label>프로젝트 별칭 {duplicate?'(분리 시 필수)':'(선택)'}<input className="field" value={alias} maxLength={60} placeholder="예시 · 장바구니 개발 서버" onChange={e=>setAlias(e.target.value)}/></label>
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
          <button className="button primary" disabled={registration.busy || locked}>{registration.busy ? '등록 중…' : '사이트 등록'}<ArrowRight size={17} /></button>
        </form>
      </section>
      <section className="card padded">
        <CardTitle icon={ListChecks} title="등록된 사이트" description="사이트를 선택해 이전 결과를 열거나 새 검사를 시작하세요." />
        {error && <Notice error>{error}</Notice>}
        {!!projects?.length && <><input type="search" className="field" aria-label="주소 또는 별칭 검색" placeholder="주소 또는 별칭 검색" value={search} onChange={e=>searchFor(e.target.value)}/>
        <label className="checkbox"><input type="checkbox" checked={archive} onChange={e=>showArchive(e.target.checked)}/>보관한 프로젝트만 보기</label>
        {!visible?.length && <p>조건에 맞는 프로젝트가 없습니다.</p>}</>}
        {!projects && !error && <p className="muted" role="status">불러오는 중…</p>}
        {projects?.length === 0 && <Empty icon={Globe2} title="등록된 사이트가 없습니다" text="사이트를 등록하면 이곳에서 이전 검사와 결과를 열 수 있습니다." />}
        {!!projects?.length && <div className="items">
          {visible?.map(project => <div key={project.id} className="recent-site"><Link className="item" to={'/projects/' + project.id + '/setup'}>
            <span className="tile small"><Globe2 size={17} /></span><div><strong>{project.alias || project.origin}</strong><small>{project.url}</small></div>
            <span className="pill neutral">{project.is_example ? '내장 예제' : environments[project.environment]}</span><ArrowRight size={17} /></Link>
            {project.last_run_id && project.last_state && <Link className="inline-link" to={'/runs/' + project.last_run_id}>최근 작업 · {runTitle(project.last_kind)} · {states[project.last_state]}</Link>}
            <ProjectLabel project={project} refresh={()=>reload(n=>n+1)}/></div>)}
        </div>}
      </section>
    </div>
    <div id="example">
      <section className="card padded review-copy"><h2>결과 읽기 예시 · 설명용</h2>
        <p><strong>쿠키 설정 확인 필요</strong> · 로그인 응답에서 쿠키의 Secure 속성을 확인하지 못한 예시입니다.</p>
        <p>응답의 Set-Cookie 항목을 확인하고, 수정 후 같은 화면을 기록해 비교하세요. 정제 과정에서 헤더가 빠지면 판단을 보류합니다.</p>
        <small>실행하지 않은 설명용 예시입니다. 아래 내장 시험은 별도로 실행합니다.</small>
      </section><ExampleCard /></div>
  </>
}

export function ProjectPage() {
  const { id } = useParams()
  return id ? <ProjectSetup key={id} id={id} /> : <Notice error>프로젝트를 찾을 수 없습니다.</Notice>
}

function ProjectSetup({ id }: { id: string }) {
  const { session } = useWorkspace()
  const [refresh, setRefresh] = useState(0)
  const { data: project, error } = useResource<Project>('/projects/' + id, refresh)
  const review = useAction()
  const [reviewSaved, setReviewSaved] = useState(false)
  const [historyPage, setHistoryPage] = useState(0)
  const { data: runs, error: historyError } = useResource<Run[]>(
    '/projects/' + id + '/runs?limit=21&offset=' + historyPage * 20, 0, 2000, runListActive)
  if (error) return <Notice error>{error}</Notice>
  if (!project) return <p className="muted" role="status">프로젝트를 불러오는 중…</p>
  return <>
    <Link className="back" to="/projects"><ArrowLeft size={16} /> 프로젝트</Link>
    <Title label="PROJECT SETUP" title={project.alias || project.origin} description={project.alias ? project.url : '사이트 범위와 검사 작업을 관리합니다.'}
      aside={<span className="pill neutral">{project.is_example ? '내장 예제' : environments[project.environment]}</span>} />
    {project.reviewed_environment && project.reviewed_environment !== project.environment &&
      <Notice>실행 범위 {environments[project.environment]} · {environments[project.reviewed_environment]} 변경 확인 필요. 운영자가 확인할 때까지 기존 실행 범위를 유지합니다.</Notice>}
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
    <ImportHar project={project} />
    {!project.is_example && !project.archived && <Link className="inline-link" to={'/dashboard?project='+project.id}>이 프로젝트의 조치 현황 열기 <ArrowRight size={16}/></Link>}
    <section className="card padded">
      <CardTitle icon={Timer} title="검사 작업 이력" description="이 사이트의 분석 작업과 결과를 볼 수 있습니다." />
      {historyError && <Notice error>{historyError} <button className="button secondary" onClick={()=>setHistoryPage(0)}>첫 페이지로</button></Notice>}
      {!runs && !historyError && <p className="muted" role="status">검사 작업을 불러오는 중…</p>}
      {runs?.length === 0 && <Empty icon={ScanLine} title={historyPage ? '마지막 페이지입니다' : '아직 검사한 기록이 없습니다'} text={historyPage ? '이전 작업으로 돌아가세요.' : '첫 작업을 시작하면 여기에 표시됩니다.'} />}
      {!!runs?.length && <div className="items">{runs.slice(0,20).map(run => <Link className="item" key={run.id} to={'/runs/' + run.id}>
        <span className="tile small"><FileJson size={17} /></span>
        <div><strong>{runTitle(run.kind)} {sampleName(run.coverage.sample_kind ?? run.coverage.example)}</strong>{run.coverage.note && <small>{run.coverage.note}</small>}<small>{time(run.created_at)}{(run.state==='completed'||run.state==='partial') && ' · 확인 범위 경고 '+(run.finding_count??0)+'건'}</small></div>
        <RunBadge state={run.state} /><ArrowRight size={17} />
      </Link>)}</div>}
      {(historyPage > 0 || runs?.length === 21) && <div className="pager">
        <button className="button secondary" onClick={() => setHistoryPage(historyPage - 1)} disabled={!runs || !historyPage}>이전 작업</button>
        <button className="button secondary" onClick={() => setHistoryPage(historyPage + 1)} disabled={runs?.length !== 21}>다음 작업</button>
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
  const [urlParams, setUrlParams] = useSearchParams()
  const filter = urlParams.get('severity') || ''
  const groupId = urlParams.get('group')
  const view = groupId || urlParams.get('view') === 'entries' ? 'entries' : 'groups'
  const backState = { search: urlParams.toString() }
  const pages = ['', ...urlParams.getAll('c').filter(v=>/^[a-f0-9]{32}$/.test(v))]
  function setPages(next:string[]) {
    const q=new URLSearchParams(urlParams)
    q.delete('c')
    next.slice(1).forEach(value=>q.append('c',value))
    setUrlParams(q)
  }
  function setView(next: 'groups' | 'entries', group?: string) {
    const q=new URLSearchParams(urlParams)
    q.delete('group')
    q.delete('view')
    if (group) q.set('group',group)
    else if (next==='entries') q.set('view','entries')
    if (groupId !== (group || null)) q.delete('c')
    setUrlParams(q)
  }
  const cancel = useAction()
  const params = new URLSearchParams({ limit: '25', cursor: pages.at(-1) ?? '' })
  if (filter) params.set('severity', filter)
  if (groupId) params.set('group', groupId)
  const query = '/runs/' + id + '/findings?' + params
  const terminal = !!run && !active(run)
  const { data: findings, error: listError } = useResource<FindingList>(terminal && view === 'entries' ? query : null)
  const { data: groups, error: groupError } = useResource<FindingGroup[]>(terminal ? '/runs/' + id + '/finding-groups' : null)
  const visibleGroups = view === 'groups' ? groups?.filter(item => !filter || item.severity === filter) : undefined
  const hash = useLocation().hash
  useEffect(()=>{
    if (!/^#row-[a-f0-9]{32}$/.test(hash)) return
    const row=document.getElementById(hash.slice(1))
    if(row) {
      row.querySelector('a')?.focus({preventScroll:true})
      row.scrollIntoView({block:'center'})
    }
  },[hash,findings,groups])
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
    {har && <HarReview run={run} />}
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
        <p className="muted">범위 밖 {coverage.out_of_scope}건 · 유효하지 않은 항목 {coverage.invalid}건 · 크기 초과 {coverage.oversized}건 · 본문 불완전 {coverage.missing_body}건</p>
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
    <section className="card padded" onClickCapture={event=>{
      if (event.ctrlKey || event.metaKey || event.shiftKey || !(event.target instanceof Element)) return
      const row=event.target.closest('a')?.closest('[id^="row-"]')
      if (row) window.history.replaceState(window.history.state,'','#'+row.id)
    }}>
      <div className="card-heading"><CardTitle icon={ListChecks} title="발견 결과" description="위험도와 증거에 따른 판정을 확인합니다." />
        <label className="filter">위험도<select disabled={!!groupId} value={filter} onChange={event => {
          const q=new URLSearchParams(urlParams)
          q.delete('c')
          if(event.target.value)q.set('severity',event.target.value)
          else q.delete('severity')
          setUrlParams(q)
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
      {visibleGroups?.length === 0 && <Empty icon={Shield} title={emptyFindingTitle(run, Boolean(filter))} text={emptyFindingMessage(run, Boolean(filter))} />}
      {!!visibleGroups?.length && <>
        <p className="muted">같은 유형·위험도·판정의 경고를 묶었습니다. 위험도가 높은 순서로 대표 증거를 볼 수 있습니다.</p>
        <ul className="focus-results">{visibleGroups.map(item => <li key={item.id} id={'row-'+item.id}>
          <div><SeverityBadge severity={item.severity} /><VerificationBadge value={item.verification} /><small>{item.count}건 · {item.alert_ref}</small></div>
          <Link className="inline-link" state={backState} to={'/findings/' + item.id}>{item.title} · 대표 증거 <ArrowRight size={15} /></Link>
          <button className="button secondary" onClick={() => setView('entries', item.id)}>해당 {item.count}건 보기</button>
        </li>)}</ul>
      </>}
      {findings?.items.length === 0 && <Empty icon={Shield} title={emptyFindingTitle(run, Boolean(filter))} text={emptyFindingMessage(run, Boolean(filter))} />}
      {!!findings?.items.length && <div className="table-wrap"><table className="findings-table">
        <thead><tr><th>검사 결과</th><th>위험도</th><th>판정</th><th>증거 항목</th><th><span className="sr-only">상세</span></th></tr></thead>
        <tbody>{findings.items.map(row => <tr key={row.id} id={'row-'+row.id}>
          <td><Link state={backState} to={'/findings/' + row.id}>{row.title}</Link><small>{row.group} · {row.alert_ref}</small></td>
          <td><SeverityBadge severity={row.severity} /></td>
          <td><VerificationBadge value={row.verification} /></td>
          <td><span className="mono">{row.entry_index != null ? '#' + row.entry_index : '상세에서 확인'} {row.path}</span></td>
          <td><Link state={backState} aria-label={row.title + ' 상세 보기'} to={'/findings/' + row.id}><ArrowUpRight size={17} /></Link></td>
        </tr>)}</tbody>
      </table></div>}
      {view === 'entries' && (pages.length > 1 || findings?.next_cursor) && <div className="pager">
        <button className="button secondary" disabled={!findings || pages.length < 2} onClick={() => setPages(pages.slice(0, -1))}>이전</button><span>{pages.length}쪽</span>
        <button className="button secondary" disabled={!findings?.next_cursor} onClick={() => {
          if (findings?.next_cursor) setPages([...pages, findings.next_cursor])
        }}>다음</button></div>}
    </section>
    <RunSupplement run={run} cases={cases} caseError={caseError} />
  </>
}

export function FindingPage() {
  const boardQuery = useLocation().state?.board
  const previous = useLocation().state?.search
  const back = new URLSearchParams()
  if (typeof previous === 'string') new URLSearchParams(previous).forEach((v,k)=>{
    if (['group','view','severity','before','c'].includes(k) && /^[a-zA-Z0-9_-]{1,64}$/.test(v)) back.append(k,v)
  })
  const backSearch = back.size ? '?'+back.toString() : ''
  const { id } = useParams()
  const { data: finding, error } = useResource<FindingDetail>('/findings/' + id)
  const { data: run } = useResource<Run>(finding ? '/runs/' + finding.run_id : null)
  if (error) return <Notice error>{error}</Notice>
  if (!finding) return <p className="muted" role="status">증거를 불러오는 중…</p>
  const rawEvidence = finding.evidence
  const evidence = rawEvidence && rawEvidence.origin && rawEvidence.method && rawEvidence.response_headers &&
    Array.isArray(rawEvidence.set_cookie_attributes) && Number.isFinite(Date.parse(rawEvidence.captured_at)) ? rawEvidence : null
  const engine = finding.engine
  const zapFinding = /^[0-9]+$/.test(finding.plugin_id)
  return <>
    <ComparisonReturn />
    <Link className="back" to={'/runs/' + finding.run_id + backSearch + '#row-'+finding.id}><ArrowLeft size={16} /> 검사 결과</Link>
    {typeof boardQuery==='string' && <Link className="inline-link" to={'/dashboard?'+new URLSearchParams(boardQuery)}>문제 목록으로 돌아가기</Link>}
    <Title label="FINDING DETAILS" title={finding.title}
      description={finding.group + ' · ' + (zapFinding ? 'ZAP ' + finding.plugin_id + ' · ' + finding.alert_ref : finding.plugin_id)}
      aside={<div className="actions"><SeverityBadge severity={finding.severity} />
        <VerificationBadge value={finding.verification} /></div>} />
    {evidence && zapFinding && <section className="card padded review-copy">
      <h2>이 응답에서 확인할 내용</h2>
      <p><strong>{checks[registry.groups.find(g=>g.rules.some(r=>String(r.plugin_id)===finding.plugin_id))?.id ?? ''] || finding.title}</strong></p>
      <p>{evidence.method} {evidence.origin} · {evidence.entry_index}번째 요청 · HTTP {evidence.status} 응답에 대한 관찰입니다. 같은 화면을 다시 기록해 설정이 바뀌었는지 확인하세요.</p>
      {run?.kind==='har' && <LocateEntry runId={finding.run_id} index={evidence.entry_index}/>}
    </section>}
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
    {!evidence && !finding.case && <Notice>{rawEvidence?'저장된 증거 정보가 불완전합니다. 같은 화면을 다시 기록하세요.':'연결된 요청·응답 증거가 없습니다.'}</Notice>}
    <Triage key={'triage-'+finding.id} id={finding.id}/>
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
            <div><strong>{item.project_alias || item.origin} {sampleName(item.sample_kind)}</strong>{item.note && <small>{item.note}</small>}<small>{runTitle(item.kind)} · 요청 {time(item.created_at)}{(item.state==='completed'||item.state==='partial') && ' · 확인 범위 경고 '+item.finding_count+'건'}</small>
              {(item.requested_by || item.username) && <small>요청자 {item.username ?? item.requested_by}</small>}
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
          <p>{checks[group.id]}</p>
          <details><summary>규칙 번호</summary><small>{group.id} · {group.rules.map(rule => rule.plugin_id).join(' · ')}</small></details></div>
      </div>)}</div>
    </section>
  </>
}
