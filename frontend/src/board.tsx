import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ArrowUpRight, CheckCircle2, ChevronRight, ClipboardList, History, RotateCcw } from 'lucide-react'
import { api, jsonPost, type Project } from './api'
import { useResource, useAction } from './resource'
import { Notice, Title } from './ui'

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

export function Triage({ id }: { id: string }) {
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
        <Link className="inline-link" to={'/dashboard?project=' + item.project_id}>
          이 프로젝트의 문제 목록 <ChevronRight size={15} />
        </Link>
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

export function Dashboard() {
  const [params, setParams] = useSearchParams()
  const [tick, reload] = useState(0)
  const [search, update] = useState(params.get('q') || '')
  const project = params.get('project') || ''
  const samples = params.get('samples') === 'true'
  const offset = Number(params.get('offset') || 0)
  const status = params.get('status') || ''
  const severity = params.get('severity') || ''
  const { data, error } = useResource<Board>('/review-board?' + params.toString(), tick)
  const projects = useResource<Project[]>('/projects', tick)
  function select(changes: Record<string, string>) {
    const q = new URLSearchParams(params)
    q.delete('offset')
    for (const [k, v] of Object.entries(changes)) v ? q.set(k, v) : q.delete(k)
    setParams(q)
  }
  const stats = data?.counts
  const max = Math.max(1, ...(data?.trend.map((x) => x.alerts) || []))
  const cards = [
    ['open', '미해결', ClipboardList],
    ['working', '수정 중', History],
    ['recheck', '재확인', RotateCcw],
    ['resolved', '수정 완료', CheckCircle2],
  ] as const
  return (
    <>
      <Title
        label=""
        title="보안 점검 현황"
        description="최근 관찰 기록에서 조치가 필요한 항목을 확인하세요."
        aside={
          <Link to="/projects" className="button primary">
            새 검사 시작 <ArrowUpRight size={16} />
          </Link>
        }
      />
      <div className="panel-filters">
        <select
          value={project}
          aria-label="프로젝트 선택"
          className="field"
          onChange={(e) => select({ project: e.target.value })}
        >
          <option value="">전체 프로젝트</option>
          {projects.data
            ?.filter((p) => !p.archived && (samples || !p.is_example))
            .map((p) => (
              <option value={p.id} key={p.id}>
                {p.alias || p.url}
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
        <button className="button secondary" onClick={() => reload((n) => n + 1)}>
          새로고침
        </button>
      </div>
      {(error || projects.error) && <Notice error>{error || projects.error}</Notice>}
      {samples && <Notice>합성 예제 또는 예제 프로젝트의 기록만 표시합니다.</Notice>}
      {!data && !error && <p role="status">검사 기록을 읽는 중…</p>}
      {data && stats && (
        <>
          {!data.trend.length && !data.items.length && (
            <section className="card padded board-intro">
              <h2>여기에서 첫 검사 결과를 추적하세요</h2>
              <p>
                브라우저에서 저장한 HAR를 가져와 분석하면 기록과 조치 현황이 이곳에 쌓입니다. 집중 점검의 코드는
                브라우저에만 남습니다.
              </p>
              <div className="actions">
                <Link className="button primary" to="/projects">
                  프로젝트 열기
                </Link>
                <a className="button secondary" href="/demo">
                  예제 대시보드 체험
                </a>
              </div>
            </section>
          )}
          <div className="count-cards">
            {cards.map(([key, label, Icon]) => (
              <button
                className="card metric"
                key={key}
                aria-pressed={status === key}
                onClick={() => select({ status: status === key ? '' : key, severity: '' })}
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
          <section className="card padded follow">
            <h2>문제 관리 · {data.total}개</h2>
            <p className="muted">
              같은 프로젝트의 규칙, 출처, 요청 방식과 가린 경로가 일치하는 관찰을 묶습니다. 수정 여부는 직접
              확인하세요. 보관한 프로젝트는 제외됩니다.
            </p>
            <form
              className="panel-filters"
              onSubmit={(e) => {
                e.preventDefault()
                select({ q: search.trim() })
              }}
            >
              <select
                className="field"
                aria-label="상태 필터"
                value={status}
                onChange={(e) => select({ status: e.target.value })}
              >
                <option value="">모든 상태</option>
                {keys.map((k) => (
                  <option key={k} value={k}>
                    {stages[k]} ({stats[k]})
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
              <input
                type="search"
                aria-label="문제 검색"
                className="field"
                placeholder="규칙, 사이트, 담당자"
                maxLength={100}
                value={search}
                onChange={(e) => update(e.target.value)}
              />
              <button className="button secondary">검색</button>
              <button
                className="button text-button"
                type="button"
                onClick={() => {
                  update('')
                  select({ q: '', severity: '', status: '' })
                }}
              >
                초기화
              </button>
            </form>
            {!data.items.length && <p>현재 조건에 해당하는 문제가 없습니다.</p>}
            {data.items.map((item) => (
              <Link
                className="issue-row"
                key={item.finding_id}
                to={'/findings/' + item.finding_id}
                state={{ board: params.toString() }}
              >
                <span className={'pill severity-' + item.severity}>{levels[item.severity]}</span>
                <div>
                  <strong>{item.title}</strong>
                  <small>
                    {[item.project_name, item.origin !== item.project_name && item.origin, item.method, item.tag,
                      '관찰 ' + item.occurrences + '회'].filter(Boolean).join(' · ')}
                  </small>
                </div>
                <div>
                  <strong>
                    {stages[item.status]} {item.repeated && '· 다시 관찰'}
                  </strong>
                  <small>
                    {item.assignee || '담당 미지정'}
                    {item.due ? ' · ' + item.due : ''}
                  </small>
                </div>
                <ChevronRight size={18} />
              </Link>
            ))}
            {(offset > 0 || data.total > 20) && (
              <div className="pager">
                <button
                  className="button secondary"
                  disabled={!offset}
                  onClick={() => select({ offset: String(offset - 20) })}
                >
                  이전
                </button>
                <span>
                  {1 + offset / 20} / {Math.max(1, Math.ceil(data.total / 20))}
                </span>
                <button
                  className="button secondary"
                  disabled={offset + 20 >= data.total}
                  onClick={() => select({ offset: String(offset + 20) })}
                >
                  다음
                </button>
              </div>
            )}
          </section>
        </>
      )}
    </>
  )
}
