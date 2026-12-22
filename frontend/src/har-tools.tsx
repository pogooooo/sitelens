import { createContext, useContext, useState, type ReactNode } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { FileJson, FileUp } from 'lucide-react'
import { api, type Project, type Run } from './api'
import { CardTitle, Notice } from './ui'
import { useWorkspace } from './workspace'
import { useAction, useResource } from './resource'
import { ExampleHarDownload } from './example'
import { GrantLink } from './grant-link'
import { inspectFile, selectedRows, packageHar, type HarFile } from './har-file'

type Draft = {
  id: string
  file: HarFile
  key: string
  origins: string[]
  exact: boolean
  confirmed: boolean
  note: string
}
const Files = createContext<{ value?: Draft; save: (v?: Draft) => void }>({ save: () => {} })
export function HarDrafts({ children }: { children: ReactNode }) {
  const [value, save] = useState<Draft>()
  return <Files.Provider value={{ value, save }}>{children}</Files.Provider>
}
const beforeId = (p: URLSearchParams) => (/^[0-9a-f]{32}$/.test(p.get('before') ?? '') ? p.get('before')! : '')
export function sampleName(value?: string) {
  if (value === 'baseline') return '수정 전 내장 시험'
  if (value === 'fixed') return '수정 후 내장 시험'
  return value === 'built_in' ? '내장 예제 파일' : value === 'example_upload' ? '예제 프로젝트의 사용자 파일' : ''
}

export function ImportHar({ project }: { project: Project }) {
  const { session, health, checkGrant } = useWorkspace()
  const { value, save } = useContext(Files)
  const draft = value?.id === project.id ? value : undefined
  const navigator = useNavigate()
  const [params] = useSearchParams()
  const before = beforeId(params)
  const upload = useAction()
  const registered = new URL(project.url).pathname
  const path = draft?.exact ? registered : null
  const rows = draft ? selectedRows(draft.file, draft.origins, path) : []
  const additional = rows.some((row) => row.url!.origin !== project.origin)
  function change(patch: Partial<Draft>) {
    if (draft) save({ ...draft, ...patch, key: crypto.randomUUID() })
    upload.setError('')
  }
  return (
    <div className="columns import-grid">
      <section className="card padded">
        <CardTitle
          icon={FileUp}
          title="HAR 파일 가져오기"
          description="브라우저에서 전송 범위를 먼저 확인하세요. 사이트에 접속하지 않습니다."
        />
        {before && (
          <Notice>
            <Link to={'/runs/' + before}>선택한 기준 결과</Link>와 새 기록의 분석이 끝나면 비교합니다.
          </Notice>
        )}
        <details className="coverage-details">
          <summary>HAR 만드는 법</summary>
          <ol>
            <li>Chrome 개발자 도구에서 Network(네트워크)를 열고 기록을 시작합니다.</li>
            <li>확인할 화면을 사용해 요청과 응답을 기록합니다.</li>
            <li>정제된 HAR로 내보내고 요청·응답에 개인정보나 인증 정보가 남았는지 확인하세요.</li>
          </ol>
        </details>
        {project.is_example && (
          <div className="actions">
            <ExampleHarDownload />
          </div>
        )}
        {!session.scan_authorized ? (
          <Notice>
            파일을 선택하기 전에 검사 권한을 등록하세요. <GrantLink />
          </Notice>
        ) : (
          <form
            onSubmit={(event) => {
              event.preventDefault()
              if (!draft || !rows.length || !health?.har_ready || (additional && !draft.confirmed)) return
              void upload.run(
                async () => {
                  await checkGrant()
                  return api<{ id: string }>('/projects/' + project.id + '/har-import', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Idempotency-Key': draft.key },
                    body: packageHar(draft.file, draft.origins, path, draft.confirmed, draft.note),
                  })
                },
                (result) => {
                  save()
                  navigator('/runs/' + result.id + (before ? '?before=' + before : ''))
                }
              )
            }}
          >
            <fieldset disabled={upload.busy} className="har-select">
              <label className="file-picker">
                <FileJson size={23} />
                <strong>{draft?.file.name || 'HAR 파일 선택'}</strong>
                <span>HAR 1.2 · 최대 25 MiB · 2,000개 요청</span>
                <input
                  type="file"
                  accept=".har,.json,application/json"
                  aria-label="HAR 파일 선택"
                  onChange={(event) => {
                    const file = event.target.files?.[0]
                    event.target.value = ''
                    if (!file) return
                    save()
                    void upload.run(
                      () => inspectFile(file),
                      (data) =>
                        save({
                          file: data,
                          id: project.id,
                          origins: data.groups.has(project.origin) ? [project.origin] : [],
                          key: crypto.randomUUID(),
                          note: '',
                          exact: false,
                          confirmed: false,
                        })
                    )
                  }}
                />
              </label>
              {draft && (
                <>
                  <div className="review-line">
                    <strong>전송할 출처 선택</strong>
                    <button type="button" className="button text-button" onClick={() => save()}>
                      파일 지우기
                    </button>
                  </div>
                  <div className="origin-list">
                    {Array.from(draft.file.groups, ([origin, count]) => (
                      <label className="checkbox" key={origin}>
                        <input
                          type="checkbox"
                          checked={draft.origins.includes(origin)}
                          disabled={
                            (project.is_example && origin !== project.origin) ||
                            (draft.origins.length >= 12 && !draft.origins.includes(origin))
                          }
                          onChange={(e) =>
                            change({
                              origins: e.target.checked
                                ? [...draft.origins, origin]
                                : draft.origins.filter((o) => o !== origin),
                              confirmed: false,
                            })
                          }
                        />
                        <span>
                          {origin} · {count}건 {origin === project.origin ? '(등록 주소)' : ''}
                        </span>
                      </label>
                    ))}
                  </div>
                  {!draft.file.groups.has(project.origin) && (
                    <Notice>등록 출처의 기록이 없습니다. 포트와 주소를 확인하세요.</Notice>
                  )}
                  <label className="checkbox">
                    <input
                      type="checkbox"
                      checked={draft.exact}
                      onChange={(e) => change({ exact: e.target.checked, confirmed: false })}
                    />
                    등록 경로와 정확히 같은 요청만 선택 ({registered})
                  </label>
                  <small>
                    {draft.exact
                      ? '선택한 출처에서 쿼리를 제외한 경로를 대조합니다.'
                      : '선택한 출처의 전체 경로를 포함합니다.'}{' '}
                    최대 12개 출처 · 선택한 요청의 쿼리와 본문도 전송됩니다.
                  </small>
                  <p className="review-count" role="status">
                    전체 {draft.file.rows.length}건 중 전송 {rows.length}건 · 제외{' '}
                    {draft.file.rows.length - rows.length}건 (주소 오류 {draft.file.invalid}건 포함)
                  </p>
                  {additional && (
                    <label className="checkbox">
                      <input
                        type="checkbox"
                        required
                        checked={draft.confirmed}
                        onChange={(e) => change({ confirmed: e.target.checked })}
                      />
                      등록 주소 외에 선택한 출처도 검사할 권한이 있습니다.
                    </label>
                  )}
                  <label>
                    검사 메모 (선택)
                    <input
                      className="field"
                      maxLength={80}
                      placeholder="예시 · 로그인 수정 후, 개인정보 제외"
                      value={draft.note}
                      onChange={(e) => change({ note: e.target.value })}
                    />
                  </label>
                </>
              )}
            </fieldset>
            {!health?.har_ready && (
              <Notice>
                파일 범위는 지금 확인할 수 있습니다. 분석하려면 격리된 ZAP 이미지와 SiteLens 워커가 필요합니다.
              </Notice>
            )}
            {upload.error && <Notice error>{upload.error}</Notice>}
            <button
              className="button primary"
              disabled={upload.busy || !rows.length || !health?.har_ready || (additional && !draft?.confirmed)}
            >
              {upload.busy ? '처리 중…' : '분석 시작'}
            </button>
          </form>
        )}
      </section>
      <section className="card padded review-copy">
        <h2>{project.alias || '분석 범위와 보관'}</h2>
        <p>
          등록 주소
          <br />
          <strong>{project.url}</strong>
        </p>
        <p>
          분석 시작을 누르면 선택한 요청과 응답, 원본 파일의 지문과 순번, 전체 건수, 메모를{' '}
          <strong>{location.origin}</strong>의 SiteLens API로 전송합니다.
        </p>
        <p>
          분석용 자료는 대기 중 암호화하고 처리하거나 취소할 때 대기열에서 삭제합니다. 취소 후에도 검사 이력, 메모와
          가린 증거 요약은 남습니다.
        </p>
        <p>정제된 파일에서 빠진 쿠키 설정과 기록하지 않은 화면은 확인할 수 없습니다.</p>
        <small>
          이 탭에서 마지막으로 선택한 파일 한 개만 임시로 기억합니다. 파일 교체, 새로고침, 로그아웃 또는 전송 완료
          시 지워집니다.
        </small>
      </section>
    </div>
  )
}

export function LocateEntry({ runId, index }: { runId: string; index: number }) {
  const { data, error } = useResource<Run>('/runs/' + runId)
  const action = useAction()
  const [path, setPath] = useState('')
  const expected = data?.coverage.original_sha256 ?? data?.coverage.source_sha256
  return (
    <details
      className="coverage-details"
      onToggle={(event) => {
        if (!event.currentTarget.open) setPath('')
      }}
    >
      <summary>내 HAR에서 원본 {index}번째 요청 찾기</summary>
      <p>
        같은 파일인지 이 탭에서 확인합니다. 쿼리는 숨기지만 경로에 개인정보가 있을 수 있습니다. 경로는 전송하거나
        저장하지 않습니다.
      </p>
      {error || (data && !expected) ? (
        <Notice>{error || '이 기록에는 원본 파일 지문이 없습니다.'}</Notice>
      ) : (
        <input
          type="file"
          disabled={!expected || action.busy}
          aria-label="원본 HAR 대조"
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            setPath('')
            if (file)
              void action.run(async () => {
                const data = await inspectFile(file)
                const url = data.rows[index - 1]?.url
                if (data.fingerprint !== expected || !url)
                  throw new Error('원본 파일과 일치하지 않습니다. 처음 가져온 파일을 선택하세요.')
                return url.origin + url.pathname
              }, setPath)
          }}
        />
      )}
      {action.error && <Notice error>{action.error}</Notice>}
      {path && (
        <p className="review-count">
          원본 일치 · {index}번째 요청 · {path}{' '}
          <button className="button secondary" onClick={() => setPath('')}>
            경로 숨기기
          </button>
        </p>
      )}
    </details>
  )
}

const states = { retained: '다시 관찰', absent: '이번에 미관찰', new: '새로 관찰', uncertain: '비교 보류' }
type Comparison = {
  items: {
    status: keyof typeof states
    reason: string | null
    origin: string
    tag: string
    method: string
    title: string
    ref: string
    before?: string
    after?: string
    old_count: number
    new_count: number
  }[]
  summary: Record<string, number>
  shared: number
  missing: number
  added: number
  complete: boolean
  same_engine: boolean
}
export function HarReview({ run }: { run: Run }) {
  const [params, setParams] = useSearchParams()
  const before = beforeId(params)
  const finished = run.state === 'completed' || run.state === 'partial'
  const c = run.coverage
  const setup = '/projects/' + run.project_id + '/setup'
  const [page, setPage] = useState(0)
  const history = useResource<Run[]>(
    finished ? '/projects/' + run.project_id + '/runs?limit=21&offset=' + page * 20 + '&before_har=' + run.id : null
  )
  const { data, error } = useResource<Comparison>(
    finished && before ? '/runs/' + run.id + '/har-comparison?before=' + before : null
  )
  const [filter, setFilter] = useState('')
  const [limit, setLimit] = useState(25)
  const items = data?.items.filter((i) => !filter || i.status === filter) ?? []
  return (
    <section className="card padded review-copy">
      <h2>{finished ? '기록에서 확인한 범위' : '선택한 기록'}</h2>
      {c.sample_kind && <strong className="pill neutral">{sampleName(c.sample_kind)}</strong>}
      {c.note && <p>메모 · {c.note}</p>}
      <p className="review-count">
        {c.total}건 중 {c.included}건 포함 · 본문 누락 또는 불완전 {c.missing_body}건
        {finished && (
          <>
            {' '}
            · 분석기가 가져온 {c.imported}건에서 {run.finding_count ?? 0}건 경고
          </>
        )}
      </p>
      <p>
        {c.exact_path ? '등록 경로만' : '선택 출처 전체 경로'} · 범위 밖 {c.out_of_scope}건 · 형식 오류 {c.invalid}
        건 · 용량 초과 {c.oversized}건
      </p>
      {Object.entries(c.origin_counts ?? {}).map(([origin, count]) => (
        <div key={origin}>
          {origin} · {count}건
        </div>
      ))}
      <p>
        쿠키 설정 헤더를 기록한 응답 {c.set_cookie_header_count ?? '미집계'}건 · 빠진 헤더의 설정은 판단할 수
        없습니다.
      </p>
      {run.state === 'partial' && (
        <Notice>
          일부 범위만 확인했습니다.{' '}
          {c.missing_body
            ? '본문이 빠진 응답을 다시 기록하세요.'
            : c.invalid
              ? '주소와 HAR 항목 형식을 확인하세요.'
              : c.oversized
                ? '용량이 큰 응답을 나누어 기록하세요.'
                : '수집 범위와 분석기 기록을 확인하세요.'}{' '}
          경고가 없어도 미확인 항목이 남습니다.
        </Notice>
      )}
      {finished ? (
        <>
          <Link className="button secondary" to={setup + '?before=' + run.id}>
            이 결과를 기준으로 새 HAR 가져오기
          </Link>
          <details open={!!before} className="coverage-details">
            <summary>이전 HAR와 비교</summary>
            {history.error && <Notice error>{history.error}</Notice>}
            <label>
              기준 기록 선택
              <select
                className="field"
                value={before}
                onChange={(e) => {
                  const next = new URLSearchParams(params)
                  if (e.target.value) next.set('before', e.target.value)
                  else next.delete('before')
                  setParams(next)
                }}
              >
                <option value="">이전 기록 선택</option>
                {before && !history.data?.slice(0, 20).some((r) => r.id === before) && (
                  <option value={before}>지정한 기준 · {before.slice(0, 8)}</option>
                )}
                {history.data?.slice(0, 20).map((r) => (
                  <option key={r.id} value={r.id}>
                    {new Date(r.created_at).toLocaleString('ko-KR')} ·{' '}
                    {r.coverage.note || sampleName(r.coverage.sample_kind) || r.finding_count + '건'}
                  </option>
                ))}
              </select>
            </label>
            {history.data?.length === 0 && <p>비교할 이전 기록이 없습니다. 같은 화면을 다시 기록해 가져오세요.</p>}
            {(page > 0 || history.data?.length === 21) && (
              <div className="pager">
                <button
                  className="button secondary"
                  disabled={!page || !history.data}
                  onClick={() => setPage(page - 1)}
                >
                  이전 기준 목록
                </button>
                <button
                  className="button secondary"
                  disabled={history.data?.length !== 21}
                  onClick={() => setPage(page + 1)}
                >
                  다음 기준 목록
                </button>
              </div>
            )}
            {before && (
              <Link className="inline-link" to={'/runs/' + before}>
                기준 결과 열기
              </Link>
            )}
            {error && <Notice error>{error}</Notice>}
            {data && (
              <>
                <p>
                  공통 경로 {data.shared}개 · 이전에만 {data.missing}개 · 이번에만 {data.added}개
                </p>
                <Notice>
                  {!data.same_engine ? '분석기 설정이 다릅니다. ' : !data.complete ? '수집이 불완전합니다. ' : ''}
                  같은 경로의 경고를 대조합니다. 이번에 관찰되지 않았어도 수정 여부는 직접 확인하세요.
                </Notice>
                <div className="actions focus-filters">
                  {Object.entries({ '': '모두', ...states }).map(([key, label]) => (
                    <button
                      key={key}
                      className="button secondary"
                      aria-pressed={filter === key}
                      onClick={() => {
                        setFilter(key)
                        setLimit(25)
                      }}
                    >
                      {label} {key ? (data.summary[key] ?? 0) : data.items.length}
                    </button>
                  ))}
                </div>
                <ul className="focus-results">
                  {items.slice(0, limit).map((i, k) => (
                    <li key={k}>
                      <strong>
                        {states[i.status]} · {i.title} ({i.old_count} → {i.new_count})
                      </strong>
                      <small>
                        {i.method} {i.origin} · 경로 {i.tag} · {i.ref}
                      </small>
                      {i.reason && <p>{i.reason}</p>}
                      <div className="actions">
                        {i.before && <Link to={'/findings/' + i.before}>이전 증거</Link>}
                        {i.after && (
                          <Link state={{ search: params.toString() }} to={'/findings/' + i.after}>
                            이번 증거
                          </Link>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
                {!items.length && <p>이 조건에 해당하는 경고가 없습니다.</p>}
                {items.length > limit && (
                  <button className="button secondary" onClick={() => setLimit(limit + 25)}>
                    더 보기
                  </button>
                )}
              </>
            )}
          </details>
        </>
      ) : (
        (run.state === 'failed' || run.state === 'cancelled') && (
          <Link className="inline-link" to={setup}>
            기록 다시 선택
          </Link>
        )
      )}
    </section>
  )
}
