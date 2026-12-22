import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { FileText, Paperclip } from 'lucide-react'
import { Title, Notice } from './ui'
import {
  readLock,
  readAdvisories,
  packageKey,
  adviceKey,
  exampleLock,
  exampleReport,
  type Package,
} from './inventory-model'

type Data = ReturnType<typeof readAdvisories>
const actions = ['검토 대기', '업데이트 검토', '재검증 필요', '조치 완료', '영향 없음']
type Decision = { key: string; action: string; at: string }
type State = { packages?: Package[]; report?: Data; lock?: string; source?: string; demo?: boolean }

export function Inventory() {
  const [state, set] = useState<State>({})
  const [decisions, save] = useState<Decision[]>([])
  const [error, warn] = useState('')
  const [query, search] = useState('')
  const [limit, more] = useState(40)
  const [busy, setBusy] = useState(false)
  const seq = useRef(0)
  function reset(next: State = {}) {
    seq.current++
    set(next)
    save([])
    warn('')
    search('')
    more(40)
    moreAlerts(40)
    setBusy(false)
  }
  async function load(file: File, kind: 'lock' | 'report' | 'log') {
    const ticket = ++seq.current
    warn('')
    setBusy(true)
    try {
      if (file.size > 12 * 1024 * 1024) throw Error('12 MiB 이하의 파일을 선택하세요.')
      const text = await file.text()
      if (ticket !== seq.current) return
      if (kind === 'log') {
        const obj = JSON.parse(text)
        if (
          obj?.schema !== 'sitelens.inventory.v1' ||
          !Array.isArray(obj.decisions) ||
          !obj.decisions.every(
            (d: Decision) =>
              typeof d?.key === 'string' &&
              actions.includes(d.action) &&
              typeof d.at === 'string' &&
              Number.isFinite(Date.parse(d.at))
          )
        )
          throw Error('SiteLens 조치 이력 파일을 확인하세요.')
        const allowed = new Set(relevant.map(adviceKey))
        if (obj.example !== !!state.demo || obj.decisions.some((d: Decision) => !allowed.has(d.key)))
          throw Error('현재 자료와 다른 조치 이력입니다. 예제 여부와 패키지, 버전, 권고 번호를 확인하세요.')
        save(obj.decisions.map((d: Decision) => ({ key: d.key, action: d.action, at: d.at })))
      } else {
        const next = state.demo ? {} : state
        if (kind === 'lock') set({ ...next, packages: readLock(text), lock: file.name })
        else set({ ...next, report: readAdvisories(text), source: file.name })
        save([])
        search('')
        more(40)
        moreAlerts(40)
      }
    } catch (e) {
      warn(
        e instanceof SyntaxError ? 'JSON 형식이 올바르지 않습니다. 이전 선택을 유지합니다.' : (e as Error).message
      )
    } finally {
      if (ticket === seq.current) setBusy(false)
    }
  }
  const packages = state.packages ?? []
  const keys = new Set(packages.map(packageKey))
  const relevant = (state.report?.alerts ?? []).filter((a) => keys.has(packageKey(a)))
  const listed = packages.filter((p) => state.report?.inspected.has(packageKey(p))).length
  const logs = new Map<string, Decision[]>()
  for (const d of decisions) {
    if (!logs.has(d.key)) logs.set(d.key, [])
    logs.get(d.key)!.push(d)
  }
  const [alertLimit, moreAlerts] = useState(40)
  const visible = packages.filter((p) => (p.name + ' ' + p.version).toLowerCase().includes(query.toLowerCase()))
  function download() {
    const blob = new Blob(
      [
        JSON.stringify(
          { schema: 'sitelens.inventory.v1', example: !!state.demo, matched: relevant, decisions },
          null,
          2
        ),
      ],
      { type: 'application/json' }
    )
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'sitelens-dependencies.json'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <>
      <Title
        label=""
        title="의존성 점검"
        description="잠금 파일의 설치 버전을 기존 보안 권고 자료와 대조합니다. 파일은 이 화면에서만 읽습니다."
        aside={
          <button
            className="button secondary"
            onClick={() =>
              reset({
                packages: readLock(exampleLock),
                report: readAdvisories(exampleReport),
                demo: true,
                lock: '예제 잠금 파일',
                source: '예제 권고',
              })
            }
          >
            예제로 체험
          </button>
        }
      />
      {state.demo && <Notice>합성 예제입니다. 실제 제품이나 취약점 정보와 관계없습니다.</Notice>}
      <div className="plot-grid">
        {(['lock', 'report'] as const).map((kind, i) => (
          <section key={kind} className="card padded follow">
            <h2>{i ? '2. 기존 권고 자료' : '1. 내 프로젝트'}</h2>
            <p>{i ? 'OSV-Scanner 또는 pip-audit의 JSON 결과' : 'package-lock.json v2·v3 또는 uv.lock v1'}</p>
            <label className="file-picker">
              <FileText size={22} />
              <strong>{(i ? state.source : state.lock) || '파일 선택'}</strong>
              <input
                type="file"
                aria-label={i ? '권고 자료 선택' : '잠금 파일 선택'}
                disabled={busy}
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  if (file) void load(file, kind)
                  e.target.value = ''
                }}
              />
            </label>
          </section>
        ))}
      </div>
      {error && <Notice error>{error}</Notice>}
      <section className="card padded follow">
        <h2>확인 범위</h2>
        <p className="review-count">
          패키지 {packages.length}개 · 자료에 일치하는 버전 {listed}개 · 일치한 권고 {relevant.length}건
        </p>
        <p>
          패키지 생태계와 이름, 버전이 모두 같은 항목만 연결합니다. 자료에 없는 패키지 {packages.length - listed}
          개는 확인할 수 없습니다. 권고가 없는 경우도 안전을 보증하지 않습니다.
        </p>
        {state.report && (
          <p>현재 잠금 파일에 해당하지 않는 권고 {state.report.alerts.length - relevant.length}건</p>
        )}
        <small>
          파일을 바꾸거나 화면을 떠나기 전에 조치 이력을 내려받으세요. 이력에는 패키지 이름과 버전이 포함됩니다.
        </small>
        <div className="actions">
          <button className="button secondary" disabled={!state.report || !state.packages} onClick={download}>
            조치 이력 저장
          </button>
          <label className="button secondary focus-file">
            <Paperclip size={14} />
            이력 불러오기
            <input
              type="file"
              aria-label="조치 이력 불러오기"
              disabled={busy || !state.packages || !state.report}
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (file) void load(file, 'log')
                e.target.value = ''
              }}
            />
          </label>
          <button className="button text-button" onClick={() => reset()}>
            자료 지우기
          </button>
        </div>
        {relevant.slice(0, alertLimit).map((a) => {
          const key = adviceKey(a)
          return (
            <article key={key}>
              <div className="review-line">
                <h3>
                  {a.name} {a.version} · {a.id}
                </h3>
                <select
                  aria-label={a.name + ' 조치 상태'}
                  className="field compact-choice"
                  value={logs.get(key)?.at(-1)?.action || actions[0]}
                  onChange={(e) =>
                    save([...decisions, { key, action: e.target.value, at: new Date().toISOString() }])
                  }
                >
                  {actions.map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </div>
              <p>수정 버전 · {a.fix || '자료에 없음'}</p>
              {a.cve && (
                <Link
                  className="inline-link"
                  target="_blank"
                  rel="noreferrer"
                  to={'/knowledge?tab=cve&id=' + a.cve}
                >
                  {a.cve} NVD 검색 화면 열기 ↗
                </Link>
              )}
              <details>
                <summary>조치 내역</summary>
                {logs.get(key)?.map((d, i) => (
                  <p key={i}>
                    {new Date(d.at).toLocaleString('ko-KR')} · {d.action}
                  </p>
                ))}
              </details>
            </article>
          )
        })}
        {relevant.length > alertLimit && (
          <button className="button secondary" onClick={() => moreAlerts(alertLimit + 40)}>
            권고 더 보기
          </button>
        )}
      </section>
      {!!packages.length && (
        <section className="card padded follow">
          <h2>패키지 목록</h2>
          <input
            aria-label="패키지 필터"
            type="search"
            className="field"
            placeholder="이름이나 버전 검색"
            value={query}
            onChange={(e) => {
              search(e.target.value)
              more(40)
            }}
          />
          {visible.slice(0, limit).map((p) => (
            <article key={packageKey(p)} className="review-line">
              <strong>
                {p.name} {p.version}
              </strong>
              <small>
                {p.eco} · {state.report?.inspected.has(packageKey(p)) ? '동일 버전 기록 있음' : '미확인'}
              </small>
            </article>
          ))}
          {visible.length > limit && (
            <button className="button secondary" onClick={() => more(limit + 40)}>
              더 보기
            </button>
          )}
        </section>
      )}
    </>
  )
}
