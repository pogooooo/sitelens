import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Link, useOutletContext, useSearchParams } from 'react-router-dom'
import {
  ArrowUpRight,
  CheckCircle2,
  ChevronRight,
  ClipboardList,
  History,
  RotateCcw,
  CircleDashed,
  CircleDot,
  CircleCheck,
  CircleMinus,
  ShieldCheck,
  UserRound,
  Calendar,
  Boxes,
  ChevronDown,
  ChartColumn,
  RefreshCw,
  SlidersHorizontal,
  Search,
  X,
  ListChecks,
  ChevronLeft,
  ScanSearch,
} from 'lucide-react'
import { api, jsonPost, type Project, type FindingDetail, type FindingKnowledge } from './api'
import { useResource, useAction } from './resource'
import { Notice } from './ui'
import { Dialog, Observation, EvidenceBlock, Stepper, RiskMark, useSelectedRow } from './console'

const stages = {
  open: '미해결',
  working: '수정 중',
  recheck: '재확인',
  resolved: '수정 완료',
  dismissed: '오탐',
  accepted: '위험 수용',
}
const levels = { high: '높음', medium: '중간', low: '낮음', informational: '정보' }
type Status = keyof typeof stages
type Risk = keyof typeof levels
type Item = {
  finding_id: string
  run_id: string
  state: string
  rule: string
  ref: string
  title: string
  project_id: string
  project_name: string
  origin: string
  method: string
  tag: string
  occurrences: number
  seen: string
  first_seen: string
  severity: Risk
  status: Status
  version: number
  assignee: string
  due?: string
  repeated: boolean
}
type Entry = {
  id: number
  status: Status
  note: string
  due?: string
  assignee: string
  actor: string
  created_at: string
}
type Board = {
  counts: Record<Status, number>
  risks: Record<Risk, number>
  items: Item[]
  total: number
  trend: { id: string; name: string; alerts: number; included: number | null; created_at: string; state: string }[]
}
const time = (s: string) => new Date(s).toLocaleString('ko-KR', { dateStyle: 'short', timeStyle: 'short' })
const keys = Object.keys(stages) as Status[]
const risks = Object.keys(levels) as Risk[]

export function Triage({ id, onSaved }: { id: string; onSaved?: () => void }) {
  const [tick, refresh] = useState(0)
  const [saved, markSaved] = useState(false)
  const state = useResource<{ item: Item; events: Entry[] }>('/findings/' + id + '/triage', tick)
  const save = useAction()
  if (state.error) return <Notice error>{state.error}</Notice>
  if (!state.data) return <p role="status">조치 기록 확인 중…</p>
  const { item, events } = state.data
  const latest = item.finding_id === id
  return (
    <section className="card padded follow">
      <div className="review-line">
        <h2>조치 관리</h2>
        {!onSaved && (
          <Link className="inline-link" to={'/dashboard?project=' + item.project_id}>
            이 프로젝트의 문제 목록 <ChevronRight size={15} />
          </Link>
        )}
      </div>
      <p>
        최초 {time(item.first_seen)} · 최근 {time(item.seen)} · 관찰 {item.occurrences}회
      </p>
      {item.repeated && <Notice>이전 조치 이후 다시 관찰됐습니다. 같은 요청인지 확인하세요.</Notice>}
      {!latest && (
        <Notice>
          같은 묶음에 다른 대표 증거가 있습니다.{' '}
          <Link to={'/findings/' + item.finding_id}>최신 대표 증거에서 조치하기</Link>
        </Notice>
      )}
      {latest && (
        <form
          key={id + ':' + item.version}
          onSubmit={(e) => {
            e.preventDefault()
            markSaved(false)
            const fd = new FormData(e.currentTarget)
            const body = {
              status: fd.get('status'),
              assignee: fd.get('assignee'),
              due: fd.get('due') || null,
              note: fd.get('note'),
              version: item.version,
            }
            void save.run(
              () => api('/findings/' + id + '/triage', { ...jsonPost(body), method: 'PATCH' }),
              () => {
                refresh((v) => v + 1)
                markSaved(true)
                onSaved?.()
              }
            )
          }}
        >
          <div className="follow-fields">
            <label>
              조치 상태
              <select className="field" aria-label="조치 상태" name="status" defaultValue={item.status}>
                {keys.map((k) => (
                  <option key={k} value={k}>
                    {stages[k]}
                  </option>
                ))}
              </select>
            </label>
            <label>
              담당자
              <input
                className="field"
                name="assignee"
                maxLength={60}
                defaultValue={item.assignee}
                placeholder="이름 또는 팀"
              />
            </label>
            <label>
              목표일
              <input className="field" type="date" name="due" defaultValue={item.due || ''} />
            </label>
          </div>
          <label>
            조치 메모
            <textarea
              className="field"
              name="note"
              maxLength={500}
              rows={2}
              placeholder="수정 내용이나 판단 근거를 남기세요. 비밀번호와 개인정보는 제외하세요."
            />
          </label>
          <small>수정 완료·오탐·위험 수용은 근거가 필요합니다. 조치 정보는 프로젝트 내부에만 저장합니다.</small>
          <div className="actions">
            <button className="button primary" disabled={save.busy}>
              조치 저장
            </button>
            <button
              type="button"
              className="button secondary"
              onClick={() => {
                markSaved(false)
                refresh((v) => v + 1)
                save.setError('')
              }}
            >
              최신 상태 확인
            </button>
            {saved && <strong role="status">저장했습니다.</strong>}
          </div>
          {save.error && <Notice error>{save.error}</Notice>}
        </form>
      )}
      {!!events.length && (
        <details className="coverage-details">
          <summary>조치 이력 · 최근 {events.length}건</summary>
          {events.map((e) => (
            <article key={e.id}>
              <strong>
                {stages[e.status]} · {e.actor}
              </strong>
              <p>{e.note || '메모 없음'}</p>
              <small>
                {time(e.created_at)} · 담당 {e.assignee || '미지정'} · 목표일 {e.due || '미정'}
              </small>
            </article>
          ))}
        </details>
      )}
    </section>
  )
}

const statusIcons = {
  open: CircleDashed,
  working: CircleDot,
  recheck: RotateCcw,
  resolved: CircleCheck,
  dismissed: CircleMinus,
  accepted: ShieldCheck,
}
function StatusLabel({ value }: { value: Status }) {
  const Icon = statusIcons[value]
  return (
    <span className={'queue-status ' + value}>
      <Icon size={14} />
      {stages[value]}
    </span>
  )
}
function ReviewHistory({ id, tick }: { id: string; tick: number }) {
  const { data, error } = useResource<{ item: Item; events: Entry[] }>('/findings/' + id + '/triage', tick)
  if (error) return <Notice error>{error}</Notice>
  if (!data) return <p role="status">이력 확인 중…</p>
  return (
    <div className="queue-log">
      <h3>조치 이력 · 최근 {data.events.length}건</h3>
      {!data.events.length && <p>아직 저장된 조치가 없습니다.</p>}
      {data.events.map((ev) => (
        <article key={ev.id}>
          <div className="lens-between">
            <StatusLabel value={ev.status} />
            <small>{time(ev.created_at)}</small>
          </div>
          <p>{ev.note || '메모 없음'}</p>
          <small>
            변경 {ev.actor} · 담당 {ev.assignee || '미지정'} · 목표일 {ev.due || '미정'}
          </small>
        </article>
      ))}
      <small>
        최초 관찰 {time(data.item.first_seen)} · 최근 관찰 {time(data.item.seen)} · 총 {data.item.occurrences}회
      </small>
    </div>
  )
}

function Retest({ item, tick }: { item: Item; tick: number }) {
  const { data, error } = useResource<FindingKnowledge>(
    '/findings/' + item.finding_id + '/knowledge?intent=retest',
    tick
  )
  if (error) return <Notice error>{error}</Notice>
  if (!data) return <p role="status">공식 근거 확인 중…</p>
  const guides = data.status === 'ready' ? data.verified_guidance : undefined
  return (
    <div className="queue-log">
      <Observation title="같은 조건에서 다시 확인">
        {guides?.length ? (
          guides.map((g, i) => (
            <div key={i}>
              <p>{g.text}</p>
              {data.sources
                .filter((s) => g.citation_ids.includes(s.id))
                .map((s) => (
                  <a className="inline-link" key={s.id} href={s.url} target="_blank" rel="noreferrer">
                    {s.title} · {s.section} <ArrowUpRight size={15} />
                  </a>
                ))}
            </div>
          ))
        ) : (
          <>
            <p>이 항목에 연결된 공식 재확인 방법을 불러올 수 없습니다.</p>
            <p>
              같은 계정과 화면에서 수정 후 기록을 준비하고, 검사 결과에서 두 시점의 수집 범위를 먼저 확인하세요.
            </p>
          </>
        )}
      </Observation>
      <Link className="button secondary" to={'/runs/' + item.run_id}>
        검사 결과에서 비교하기 <ArrowUpRight size={16} />
      </Link>
    </div>
  )
}

function ResponseEvidence({ finding, item }: { finding: FindingDetail; item: Item }) {
  const evidence = finding.evidence
  if (
    !evidence ||
    !evidence.method ||
    !evidence.origin ||
    !evidence.response_headers ||
    !Array.isArray(evidence.set_cookie_attributes)
  ) {
    return (
      <Observation title="검사 기록">
        <p>{finding.title}</p>
        <p>표시할 응답 헤더 요약이 없습니다. 상세 화면에서 판정 근거를 확인하세요.</p>
      </Observation>
    )
  }
  const headers: [string, string][] = [['HTTP', String(evidence.status)]]
  for (const [name, v] of Object.entries(evidence.response_headers)) {
    headers.push([name + ':', (v.values?.join(', ') || '값 마스킹') + (v.count > 1 ? ' (' + v.count + '개)' : '')])
  }
  evidence.set_cookie_attributes.forEach((c, i) =>
    headers.push([
      '쿠키 ' + (i + 1),
      'Secure ' +
        (c.secure ? '있음' : '없음') +
        ' · HttpOnly ' +
        (c.http_only ? '있음' : '없음') +
        ' · SameSite ' +
        (c.same_site ?? '없음'),
    ])
  )
  return (
    <>
      <div className="lens-request">
        <strong>{evidence.method}</strong>
        <code>
          {evidence.origin}
          <b>{evidence.path}</b>
        </code>
        <small>응답 {evidence.status}</small>
      </div>
      <EvidenceBlock title="응답 헤더 요약" lines={headers} />
      <Observation title="관찰한 내용">
        <p>{finding.group} 관련 경고가 기록됐습니다. 경로와 일부 헤더 값은 가려서 표시합니다.</p>
        <p>
          기록 #{evidence.entry_index} · 경로 식별값 {evidence.path_tag || '미기록'} · {time(item.seen)}
        </p>
        {headers.length === 1 && <p>저장된 보안 헤더가 없습니다. 기록 누락 여부를 먼저 확인하세요.</p>}
        {(!evidence.body_complete || item.state === 'partial') && (
          <p>일부만 수집하거나 분석한 결과입니다. 전체 검사 결과에서 제외된 범위를 확인하세요.</p>
        )}
        {item.repeated && <p>이전 조치 이후 다시 관찰됐습니다.</p>}
      </Observation>
    </>
  )
}

function Inspector({
  item,
  prev,
  next,
  tick,
  edit,
  back,
}: {
  item: Item
  prev?: () => void
  next?: () => void
  tick: number
  edit: () => void
  back: string
}) {
  const [tab, show] = useState(0)
  const { data, error } = useResource<FindingDetail>('/findings/' + item.finding_id, tick)
  const isZap = /^\d+$/.test(item.rule)
  return (
    <section className="inspector" aria-label="선택한 문제">
      <div className="lens-between">
        <div className="lens-trail">
          <span>{item.project_name}</span>
          <i>/</i>
          <code>
            {isZap ? 'ZAP ' : ''}
            {item.ref || item.rule}
          </code>
        </div>
        <Stepper previous={prev} next={next} />
      </div>
      <h2>{item.title}</h2>
      <div className="lens-tags">
        <span className={'pill severity-' + item.severity}>{levels[item.severity]}</span>
        <StatusLabel value={item.status} />
        <span className="tag-label">{item.occurrences}회 관찰</span>
        <Link className="inline-link" to={'/findings/' + item.finding_id} state={{ board: back }}>
          전체 증거 <ArrowUpRight size={15} />
        </Link>
      </div>
      <div className="lens-tabs">
        {['응답 증거', '재확인 방법', '조치 이력'].map((label, i) => (
          <button key={label} aria-pressed={tab === i} onClick={() => show(i)}>
            {label}
          </button>
        ))}
      </div>
      {tab === 0 ? (
        error ? (
          <Notice error>{error}</Notice>
        ) : data ? (
          <ResponseEvidence item={item} finding={data} />
        ) : (
          <p role="status">증거 확인 중…</p>
        )
      ) : tab === 1 ? (
        <Retest item={item} tick={tick} />
      ) : (
        <ReviewHistory id={item.finding_id} tick={tick} />
      )}
      <div className="lens-footer">
        <span>
          <b className="lens-profile">{item.assignee?.slice(0, 1) || <UserRound size={14} />}</b>
          <span>{item.assignee || '담당 미지정'}</span>
        </span>
        <span>
          <Calendar size={16} />
          {item.due || '목표일 미정'}
        </span>
        <button className="button primary" onClick={edit}>
          조치 관리 <ArrowUpRight size={16} />
        </button>
      </div>
    </section>
  )
}

function Overview({ data, status, choose }: { data: Board; status: string; choose: (s: string) => void }) {
  const stats = data.counts,
    max = Math.max(1, ...data.trend.map((x) => x.alerts))
  const cards = [
    ['open', '미해결', ClipboardList],
    ['working', '수정 중', History],
    ['recheck', '재확인', RotateCcw],
    ['resolved', '수정 완료', CheckCircle2],
  ] as const
  return (
    <>
      <div className="count-cards">
        {cards.map(([key, label, Icon]) => (
          <button
            className="card metric"
            key={key}
            aria-pressed={status === key}
            onClick={() => choose(status === key ? '' : key)}
          >
            <span>
              <Icon size={17} />
              {label}
            </span>
            <strong>{stats[key]}</strong>
          </button>
        ))}
      </div>
      <div className="plot-grid">
        <section className="card padded">
          <h2>조치가 필요한 문제</h2>
          <small>미해결 · 수정 중 · 재확인</small>
          <div className="risk-bars">
            {risks.map((k) => (
              <div className={'risk-bar ' + k} key={k}>
                <span>{levels[k]}</span>
                <progress
                  aria-label={levels[k]}
                  value={data.risks[k]}
                  max={Math.max(1, ...Object.values(data.risks))}
                />
                <b>{data.risks[k]}</b>
              </div>
            ))}
          </div>
        </section>
        <section className="card padded">
          <h2>최근 검사별 경고 수</h2>
          <small>최대 8회 · 경고 원본 건수 · 점선은 일부 완료</small>
          {!data.trend.length ? (
            <p>아직 완료한 기록이 없습니다.</p>
          ) : (
            <div className="spark">
              {data.trend.map((t) => {
                const label =
                  t.name +
                  ' · ' +
                  time(t.created_at) +
                  ' · 경고 ' +
                  t.alerts +
                  '건 · 포함 ' +
                  (t.included ?? '미집계') +
                  '건' +
                  (t.state === 'partial' ? ' · 일부 완료' : '')
                return (
                  <Link key={t.id} title={label} aria-label={label} to={'/runs/' + t.id} className={t.state}>
                    <b>{t.alerts}</b>
                    <svg viewBox="0 0 32 80" aria-hidden="true">
                      <rect
                        x="2"
                        width="28"
                        rx="4"
                        y={78 - Math.max(2, (t.alerts / max) * 76)}
                        height={Math.max(2, (t.alerts / max) * 76)}
                      />
                    </svg>
                    <small>
                      {new Date(t.created_at).toLocaleDateString('ko-KR', { month: 'numeric', day: 'numeric' })}
                    </small>
                  </Link>
                )
              })}
            </div>
          )}
          <small>출처와 수집 범위가 다르면 건수가 달라집니다. 막대를 눌러 확인하세요.</small>
        </section>
      </div>
    </>
  )
}

export function Dashboard() {
  const [params, setParams] = useSearchParams()
  const [tick, reload] = useState(0)
  const [filters, setFilters] = useState(false)
  const [summary, showSummary] = useState(false)
  const [editing, edit] = useState('')
  const { projectHost } = useOutletContext<{ projectHost: HTMLDivElement | null }>()
  const project = params.get('project') || '',
    samples = params.get('samples') === 'true'
  const offset = Math.max(0, Number(params.get('offset')) || 0),
    status = params.get('status') || '',
    severity = params.get('severity') || ''
  const query = params.get('q') || '',
    [search, update] = useState(query)
  const filtersOnly = new URLSearchParams(params)
  filtersOnly.delete('selected')
  const key = filtersOnly.toString()
  const { data, error } = useResource<Board>('/review-board?' + key, tick)
  const projects = useResource<Project[]>('/projects', tick)
  const selected = data?.items.find((x) => x.finding_id === params.get('selected')) ?? data?.items[0]
  const index = selected && data ? data.items.indexOf(selected) : -1
  const rows = useSelectedRow(selected?.finding_id ?? '', key)
  const input = useRef<HTMLInputElement>(null)
  function select(changes: Record<string, string>, replace = false) {
    const q = new URLSearchParams(params)
    if (!changes.selected) {
      q.delete('offset')
      q.delete('selected')
    }
    for (const [k, v] of Object.entries(changes)) v ? q.set(k, v) : q.delete(k)
    setParams(q, { replace })
  }
  useEffect(() => update(query), [query])
  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if (
        e.key !== '/' ||
        e.altKey ||
        e.metaKey ||
        e.ctrlKey ||
        document.querySelector('dialog[open]') ||
        (e.target instanceof Element && e.target.closest('input,textarea,select,[contenteditable]'))
      )
        return
      if (input.current?.offsetWidth) {
        e.preventDefault()
        input.current.focus()
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [])
  useEffect(() => {
    if (data && offset > 0 && offset >= data.total)
      select({ offset: String(Math.max(0, Math.floor((data.total - 1) / 20) * 20)) }, true)
  }, [data, offset])
  const pick = (i: number) => {
    const id = data?.items[i]?.finding_id
    if (id) select({ selected: id }, true)
  }
  const hasFilter = !!(status || severity || query || samples || project)
  const activeProject = projects.data?.find((p) => p.id === project)
  const filterLabels = [samples && '예제 기록', risks.includes(severity as Risk) && levels[severity as Risk], query]
  const statusLabel = keys.includes(status as Status) && stages[status as Status]
  const desktopLabels = [...filterLabels, filterStatus(status) && statusLabel].filter(Boolean).join(' · ')
  const mobileLabels = [
    project && (activeProject?.alias || activeProject?.url || '선택한 프로젝트'),
    ...filterLabels,
    statusLabel,
  ]
    .filter(Boolean)
    .join(' · ')
  const projectSelect = (title: string) => (
    <label className="lens-project">
      <Boxes size={17} />
      <select aria-label={title} value={project} onChange={(e) => select({ project: e.target.value })}>
        <option value="">전체 프로젝트</option>
        {projects.data
          ?.filter((p) => !p.archived && (samples || !p.is_example))
          .map((p) => (
            <option value={p.id} key={p.id}>
              {p.alias || p.url}
            </option>
          ))}
      </select>
      <ChevronDown size={14} />
    </label>
  )
  return (
    <>
      {projectHost && createPortal(projectSelect('프로젝트 선택'), projectHost)}
      <div className="workdesk">
        <section className="queue" aria-label="문제 목록">
          <div className="queue-controls">
            <div className="lens-between">
              <h1>검토 대기열 {data && <b>{data.total}</b>}</h1>
              <div className="lens-actions">
                <button
                  className="lens-icon"
                  title="점검 요약"
                  aria-label="점검 요약"
                  onClick={() => showSummary(true)}
                  disabled={!data}
                >
                  <ChartColumn size={19} />
                </button>
                <button
                  className="lens-icon"
                  title="새로고침"
                  aria-label="새로고침"
                  onClick={() => reload((t) => t + 1)}
                >
                  <RefreshCw size={17} />
                </button>
                <button
                  className={'lens-icon ' + (hasFilter ? 'is-filtered' : '')}
                  aria-expanded={filters}
                  title="필터"
                  aria-label="필터"
                  onClick={() => setFilters((v) => !v)}
                >
                  <SlidersHorizontal size={18} />
                </button>
              </div>
            </div>
            <form
              className="lens-search"
              onSubmit={(e) => {
                e.preventDefault()
                select({ q: search.trim() })
              }}
            >
              <button type="submit" aria-label="문제 검색 실행">
                <Search size={17} />
              </button>
              <input
                type="search"
                aria-label="문제 검색"
                placeholder="규칙, 사이트, 담당자 검색"
                ref={input}
                value={search}
                maxLength={100}
                onChange={(e) => {
                  update(e.target.value)
                  if (!e.target.value && query) select({ q: '' })
                }}
              />
              {search ? <button type="submit">검색</button> : <kbd>/</kbd>}
            </form>
            {filters && (
              <div className="queue-options">
                {projectSelect('프로젝트 필터')}
                <select
                  className="field"
                  aria-label="상태 필터"
                  value={status}
                  onChange={(e) => select({ status: e.target.value })}
                >
                  <option value="">모든 상태</option>
                  {keys.map((k) => (
                    <option key={k} value={k}>
                      {stages[k]} {data ? '(' + data.counts[k] + ')' : ''}
                    </option>
                  ))}
                </select>
                <select
                  className="field"
                  aria-label="위험도 필터"
                  value={severity}
                  onChange={(e) => select({ severity: e.target.value })}
                >
                  <option value="">모든 위험도</option>
                  {risks.map((k) => (
                    <option key={k} value={k}>
                      {levels[k]}
                    </option>
                  ))}
                </select>
                <label className="checkbox">
                  <input
                    type="checkbox"
                    checked={samples}
                    onChange={(e) => select({ samples: e.target.checked ? 'true' : '', project: '' })}
                  />
                  예제 기록만 보기
                </label>
                <button
                  className="button text-button"
                  onClick={() => {
                    update('')
                    setParams({})
                  }}
                >
                  필터 초기화
                </button>
              </div>
            )}
            <div className="queue-tabs">
              {['', 'open', 'working', 'recheck'].map((k) => (
                <button key={k} aria-pressed={status === k} onClick={() => select({ status: k })}>
                  {k ? stages[k as Status] : '전체'}
                </button>
              ))}
            </div>
            {hasFilter && (
              <div className={'filter-caption ' + (desktopLabels ? '' : 'filter-mobile')}>
                <span className="filter-wide">{desktopLabels}</span>
                <span className="filter-narrow">{mobileLabels}</span>
                <button
                  className="lens-icon"
                  aria-label="필터 해제"
                  onClick={() => {
                    update('')
                    setParams({})
                  }}
                >
                  <X size={15} />
                </button>
              </div>
            )}
          </div>
          {projects.error && <Notice error>{projects.error}</Notice>}
          <div className="queue-scroll" ref={rows}>
            {data?.items.map((it, i) => (
              <button
                className="queue-item"
                key={it.finding_id}
                aria-pressed={selected === it}
                onClick={() => pick(i)}
              >
                <RiskMark label={levels[it.severity]} level={it.severity} />
                <span className="queue-label">
                  <strong>{it.title}</strong>
                  <code>
                    {it.method} {it.origin}
                  </code>
                  <small>
                    {[it.project_name !== it.origin && it.project_name, it.tag && '경로 ' + it.tag, it.assignee]
                      .filter(Boolean)
                      .join(' · ')}
                  </small>
                </span>
                <StatusLabel value={it.status} />
              </button>
            ))}
            {data && !data.items.length && <p className="queue-empty">표시할 문제가 없습니다.</p>}
          </div>
          {data && (
            <div className="queue-pager">
              <span>
                <ListChecks size={16} /> 문제 {data.total}개
              </span>
              {(offset > 0 || data.total > 20) && (
                <>
                  <button
                    aria-label="이전 페이지"
                    className="lens-icon"
                    disabled={!offset}
                    onClick={() => select({ offset: String(Math.max(0, offset - 20)) })}
                  >
                    <ChevronLeft size={16} />
                  </button>
                  {1 + Math.floor(offset / 20)} / {Math.max(1, Math.ceil(data.total / 20))}
                  <button
                    aria-label="다음 페이지"
                    className="lens-icon"
                    disabled={offset + 20 >= data.total}
                    onClick={() => select({ offset: String(offset + 20) })}
                  >
                    <ChevronRight size={16} />
                  </button>
                </>
              )}
              <button className="inline-link" onClick={() => showSummary(true)}>
                요약 보기
              </button>
            </div>
          )}
        </section>
        {error ? (
          <div className="queue-placeholder">
            <Notice error>{error}</Notice>
            <button
              className="button secondary"
              onClick={() => {
                setParams({})
                reload((t) => t + 1)
              }}
            >
              전체 다시 보기
            </button>
          </div>
        ) : !data ? (
          <p role="status" className="queue-placeholder">
            검사 기록을 읽는 중…
          </p>
        ) : selected ? (
          <Inspector
            key={selected.finding_id}
            item={selected}
            tick={tick}
            edit={() => edit(selected.finding_id)}
            back={params.toString()}
            prev={index > 0 ? () => pick(index - 1) : undefined}
            next={index < data.items.length - 1 ? () => pick(index + 1) : undefined}
          />
        ) : (
          <section className="queue-placeholder">
            <ScanSearch size={43} />
            <h2>
              {hasFilter
                ? '조건에 맞는 문제가 없습니다'
                : data.trend.length
                  ? '저장된 경고가 없습니다'
                  : '첫 검사 기록을 열어보세요'}
            </h2>
            <p>
              {hasFilter
                ? '필터를 바꾸거나 전체 프로젝트를 확인하세요.'
                : data.trend.length
                  ? '점검 요약에서 기록별 수집 범위와 검사 결과를 확인할 수 있습니다.'
                  : '브라우저 기록을 분석하면 이곳에서 응답 증거와 조치 이력을 함께 확인할 수 있습니다.'}
            </p>
            <div className="actions">
              {hasFilter ? (
                <button
                  className="button primary"
                  onClick={() => {
                    update('')
                    setParams({})
                  }}
                >
                  전체 보기
                </button>
              ) : (
                <Link to="/projects" className="button primary">
                  프로젝트 열기
                </Link>
              )}
              {data.trend.length ? (
                <button className="button secondary" onClick={() => showSummary(true)}>
                  검사 추이
                </button>
              ) : (
                <a className="button secondary" href="/demo">
                  예제로 체험
                </a>
              )}
            </div>
          </section>
        )}
      </div>
      {summary && data && (
        <Dialog title="점검 요약" close={() => showSummary(false)}>
          <Overview
            data={data}
            status={status}
            choose={(s) => {
              select({ status: s, severity: '' })
              showSummary(false)
            }}
          />
        </Dialog>
      )}
      {editing && (
        <Dialog title="문제 조치" close={() => edit('')}>
          <Triage key={editing} id={editing} onSaved={() => reload((t) => t + 1)} />
        </Dialog>
      )}
    </>
  )
}

function filterStatus(value: string) {
  return ['resolved', 'dismissed', 'accepted'].includes(value)
}
