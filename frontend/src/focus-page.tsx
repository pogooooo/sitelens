import { useEffect, useRef, useState, type ChangeEvent } from 'react'
import { useFocusDraft, type ReviewReport } from './focus/drafts'
import { AccessTable, readRows } from './focus/access-table'
import { GrantLink } from './grant-link'
import { Link, Navigate, useParams } from 'react-router-dom'
import { ArrowRight, Braces, Database, Download, UsersRound } from 'lucide-react'
import { Notice, Title } from './ui'
import { useWorkspace } from './workspace'
import { useAction } from './resource'
import { controlCases, type Counts } from './focus/cases'
import { byteLimit, isTopic, topics, verdictLabels, type Observation, type Topic, type Verdict } from './focus/model'

const ids: Topic[] = ['sql', 'xss', 'access']
const icons = { sql: Database, xss: Braces, access: UsersRound }
const priority: Verdict[] = ['review', 'unknown', 'observed']
const styles = { review: 'status-partial', unknown: 'neutral', observed: 'green' }

async function inspectSource(topic: Topic, source: string, filename?: string) {
  if (topic === 'sql') return (await import('./focus/sql')).inspectSql(source)
  if (topic === 'xss') return (await import('./focus/xss')).inspectXss(source, filename)
  return (await import('./focus/access')).inspectAccess(source)
}

function describe(counts: Counts) {
  return priority.filter(v => counts[v]).map(v => verdictLabels[v] + ' ' + counts[v] + '건').join(' · ') || '관찰 0건'
}

function ExampleSuite({ topic }: { topic: Topic }) {
  const { session } = useWorkspace()
  const action = useAction()
  const [results, setResults] = useState<{ matches: boolean, actual: Counts }[]>()
  const cases = controlCases[topic]
  async function check() {
    return Promise.all(cases.map(async item => {
      const actual: Counts = {}
      for (const row of await inspectSource(topic, item.source)) actual[row.verdict] = (actual[row.verdict] ?? 0) + 1
      return { matches: priority.every(v => (item.expected[v] ?? 0) === (actual[v] ?? 0)), actual }
    }))
  }
  return <details className="card padded focus-suite">
    <summary>{topics[topic].title} 기준 사례 {cases.length}개 보기</summary>
    <p>준비된 예시를 각각 점검해 예상 판정과 실제 판정을 비교합니다.</p>
    <button className="button secondary" disabled={action.busy || !session.scan_authorized}
      onClick={() => void action.run(check, setResults)}>{action.busy ? '점검 중…' : '기준 사례 모두 점검'}</button>
    {action.error && <Notice error>{action.error}</Notice>}
    {results && <p role="status"><strong>{cases.length}개 중 {results.filter(r => r.matches).length}개 예상 판정과 일치</strong></p>}
    <ul>{cases.map((item, i) => <li key={item.name}><details>
      <summary>{item.name}{results && <span className={'pill ' + (results[i].actual.review ? 'status-partial' : 'neutral')}>
        {topic === 'access' ? '기록 판정' : '코드 판정'} · {describe(results[i].actual)}</span>}</summary>
      <p>점검기 예시 검증 · {results ? (results[i].matches ? '예상 판정과 일치' : '예상 판정과 다름') : '미실행'}<br />예상 · {describe(item.expected)}</p>
      <pre>{item.source}</pre>
    </details></li>)}</ul>
  </details>
}

export function TopicLinks({ selected }: { selected?: Topic }) {
  return <nav className="topic-links" aria-label="집중 점검 주제">{ids.map(id => {
    const Icon = icons[id]
    return <Link key={id} to={'/focus/' + id} aria-current={selected === id ? 'page' : undefined}>
      <Icon size={20} aria-hidden="true" /><div><strong>{topics[id].title}</strong><small>{topics[id].question}</small></div><ArrowRight size={16} />
    </Link>
  })}</nav>
}

function Results({ report, stale, onLine }: { report: ReviewReport, stale: boolean, onLine: (n: number) => void }) {
  const [exportName, setExportName] = useState(report.filename || topics[report.topic].title)
  const stamp = report.checkedAt.replace(/[:.]/g, '-')
  const [filter, setFilter] = useState<Verdict | 'all'>('all')
  const [page, setPage] = useState(0)
  const groups = priority.map(verdict => ({ verdict, items: report.observations.filter(row => row.verdict === verdict) }))
  const rows = groups.filter(group => filter === 'all' || group.verdict === filter).flatMap(group => group.items)
  function download() {
    const text = JSON.stringify({ topic: topics[report.topic].title, source: report.example ? '내장 예시' : '사용자 자료',
      name: exportName.trim(), original_filename: report.filename || null, checked_at: report.checkedAt,
      scope: topics[report.topic].scope, reference: topics[report.topic].url, observations: report.observations }, null, 2)
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
    const a = document.createElement('a')
    a.href = url
    const safe = exportName.trim().replace(/[^\p{L}\p{N}_.-]+/gu, '-').slice(0, 60)
    a.download = 'sitelens-' + (safe || report.topic) + '-' + stamp + '.json'
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return <section className="card padded" aria-label="집중 점검 결과">
    <div className="card-heading"><h2>{report.example ? '예시 점검 결과' : '내 자료 점검 결과'}</h2>
      <button className="button secondary" onClick={download}><Download size={15} />결과 파일 내려받기</button></div>
    {stale && <Notice>이전 입력 기준 결과입니다. 새 입력을 점검하면 갱신됩니다.</Notice>}
    <p className="muted">{new Date(report.checkedAt).toLocaleString('ko-KR')} · {report.filename || (report.example ? '내장 예시' : '직접 입력')} · 계속 보관하려면 결과 파일을 내려받으세요.</p>
    <label>저장할 결과 이름 <input value={exportName} onChange={e => setExportName(e.target.value)} maxLength={80} /></label>
    {!report.observations.length ? <p className="focus-note">{report.topic === 'xss'
      ? '코드를 읽었습니다. 지원하는 HTML 삽입·텍스트 대입 위치는 0개입니다. 일반 JSX 텍스트 출력은 이 집계에 포함되지 않습니다.'
      : '자료를 읽었습니다. 이 자료에서 지원하는 점검 위치는 0개입니다.'}</p> : <>
      <div className="actions focus-filters" role="group" aria-label="판정 필터">
        <button className="button secondary" aria-pressed={filter === 'all'} onClick={() => { setFilter('all'); setPage(0) }}>전체 {report.observations.length}</button>
        {groups.map(({ verdict, items }) => <button key={verdict} className="button secondary" aria-pressed={filter === verdict}
          onClick={() => { setFilter(verdict); setPage(0) }}>{verdictLabels[verdict]} {items.length}</button>)}
      </div>
      <ol className="focus-results">{rows.slice(page * 20, (page + 1) * 20).map((row, index) => <li key={index}>
        <div><span className={'pill ' + styles[row.verdict]}>{verdictLabels[row.verdict]}</span>
          {/^[0-9]+행$/.test(row.location) && !stale ? <button className="line-link" onClick={() => onLine(parseInt(row.location))}>{row.location} 코드 보기</button> : <small>{row.location}</small>}</div>
        <strong>{row.title}</strong><p>{row.detail}</p>
      </li>)}</ol>
      {!rows.length && <p className="muted">이 판정에 해당하는 항목이 없습니다.</p>}
      {rows.length > 20 && <div className="pager">
        <button className="button secondary" disabled={page === 0} onClick={() => setPage(page - 1)}>이전</button>
        <span>{page + 1} / {Math.ceil(rows.length / 20)}</span>
        <button className="button secondary" disabled={(page + 1) * 20 >= rows.length} onClick={() => setPage(page + 1)}>다음</button>
      </div>}
    </>}
  </section>
}

function Review({ topic }: { topic: Topic }) {
  const { session } = useWorkspace()
  const config = topics[topic]
  const [draft, update] = useFocusDraft(topic)
  const { source, filename, example, report } = draft
  const editor = useRef<HTMLTextAreaElement>(null)
  const rows = topic === 'access' ? readRows(source) : null
  const table = topic === 'access' && !draft.jsonMode && rows !== null
  function showLine(n: number) {
    const el = editor.current
    if (!el) return
    const lines = source.split('\n')
    const start = lines.slice(0,n-1).reduce((sum,line) => sum + line.length + 1, 0)
    el.focus()
    el.setSelectionRange(start, start + (lines[n-1]?.length || 0))
    el.scrollTop = Math.max(0, (n - 3) * parseFloat(getComputedStyle(el).lineHeight))
    el.scrollIntoView({ block: 'center' })
  }
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const revision = useRef(0)
  const resultHeading = useRef<HTMLDivElement>(null)
  function replace(text: string, name = '', sample = false) {
    revision.current++
    update({ source: text, filename: name, example: sample })
    setError(''); setBusy(false)
  }
  useEffect(() => () => { revision.current++ }, [])
  async function readFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    const ticket = ++revision.current
    setBusy(false)
    if (file.size > byteLimit) { setError('64 KiB 이하의 파일을 선택하세요.'); return }
    if (!config.accept.split(',').some(ext => file.name.toLowerCase().endsWith(ext))) { setError(config.accept + ' 파일을 선택하세요.'); return }
    setBusy(true)
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
      if (ticket !== revision.current) return
      if (!text.trim()) throw new Error('빈 파일입니다.')
      if (topic === 'sql') (await import('./focus/sql')).parseSqlSource(text)
      else if (topic === 'xss') (await import('./focus/xss')).parseXssSource(text, file.name)
      else (await import('./focus/access')).parseAccessRecords(text)
      if (ticket === revision.current) replace(text, file.name)
    } catch (failure) {
      if (ticket === revision.current) {
        setError(failure instanceof TypeError ? 'UTF-8 텍스트 파일을 선택하세요.' : (failure as Error).message)
        setBusy(false)
      }
    }
  }
  async function inspect() {
    const ticket = ++revision.current
    setError(''); setBusy(true)
    try {
      if (new TextEncoder().encode(source).length > byteLimit) throw new Error('입력 자료는 64 KiB 이하여야 합니다.')
      const observations = await inspectSource(topic, source, filename)
      if (ticket === revision.current) {
        update({ report: { topic, example, observations, filename, sourceText: source, checkedAt: new Date().toISOString() } })
        requestAnimationFrame(() => resultHeading.current?.focus())
      }
    } catch (failure) {
      if (ticket === revision.current) setError(failure instanceof Error ? failure.message : '자료를 읽을 수 없습니다.')
    } finally {
      if (ticket === revision.current) setBusy(false)
    }
  }
  return <>
    <section className="card padded focus-input">
      <h2>{config.question}</h2><p>{topic === 'sql' ? '검색어를 DB 명령에 직접 합치는 위치와 값을 분리한 위치를 코드에서 찾습니다.' :
        topic === 'xss' ? '사용자 이름 같은 값을 글자로 표시하는지, HTML로 해석하는 위치에 넣는지 코드를 읽습니다.' :
        '제출한 관찰 기록으로 누가 어떤 자료를 볼 수 있었는지 비교합니다.'}</p>
      <details><summary>점검 범위와 공식 근거</summary><p>{config.scope}</p>
        <a className="inline-link" href={config.url} target="_blank" rel="noreferrer">OWASP 방어 지침 보기 ↗</a></details>
      {topic === 'access' && <details><summary>권한 기록 형식</summary>
        <p>자료 이름(resource), 작업(action), 역할(role), 예상 결정(expected), 실제 관찰(observed)을 입력합니다. 역할은 owner, peer, guest, admin 중 하나이고 결정은 allow, deny, unknown 중 하나입니다. 같은 자료·작업·역할마다 기록 하나를 사용하세요.</p>
      </details>}
      {example && topic === 'sql' && <div className="sample-pair"><div><strong>문제 가능성이 있는 작성법</strong><p>검색어를 명령문에 직접 합칩니다.</p><code>{config.sample.split('\n')[1].trim()}</code></div>
        <div><strong>입력값을 분리한 작성법</strong><p>명령과 검색어를 따로 전달합니다.</p><code>{config.sample.split('\n').at(-2)?.trim()}</code></div></div>}
      {!table && <label htmlFor="focus-source">{config.input}</label>}
      <div className="actions">
        <button className="button secondary" onClick={() => replace(config.sample, '', true)}>예시 불러오기</button>
        <label className="button secondary focus-file">내 파일 열기<input type="file" aria-label="내 파일 열기" accept={config.accept} onChange={readFile} /></label>
        {filename && <span className="focus-filename">{filename}</span>}
      </div>
      {topic === 'access' && <button className="button secondary" disabled={!table && rows === null}
        onClick={() => update({ jsonMode: table })}>{table ? 'JSON으로 편집' : '표로 편집'}</button>}
      {table && rows ? <AccessTable rows={rows} change={next => replace(next.length ? JSON.stringify(next, null, 2) : '', filename)} /> :
        <textarea ref={editor} id="focus-source" value={source} rows={7} spellCheck={false} maxLength={byteLimit + 1}
          onChange={e => replace(e.target.value, filename)} placeholder="자료를 붙여넣거나 예시를 불러오세요." />}
      <small>같은 탭에서는 입력과 직전 결과가 유지됩니다. 새로고침하거나 로그아웃하면 지워집니다. 파일은 UTF-8, 최대 64 KiB입니다.</small>
      {error && <Notice error>{error}</Notice>}
      {!session.scan_authorized && <Notice>검사 권한이 필요합니다. <GrantLink /></Notice>}
      <button className="button primary" disabled={busy || !source.trim() || !session.scan_authorized} onClick={inspect}>
        {busy ? '자료 읽는 중…' : '이 자료 점검하기'} <ArrowRight size={16} /></button>
    </section>
    {report && <div ref={resultHeading} tabIndex={-1}><Results key={report.checkedAt} report={report}
      stale={source !== report.sourceText || filename !== report.filename || example !== report.example} onLine={showLine} /></div>}
    <ExampleSuite topic={topic} />
  </>
}

export function FocusPage() {
  const { topic } = useParams()
  if (!isTopic(topic)) return <Navigate to="/focus/sql" replace />
  return <><Title label="" title="집중 점검" description="주제를 하나 선택하고, 내 코드나 테스트 기록에서 검토할 위치를 찾으세요." />
    <TopicLinks selected={topic} /><Review key={topic} topic={topic} /></>
}
