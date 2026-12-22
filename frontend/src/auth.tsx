import { useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { ArrowRight, KeyRound, LockKeyhole, UserRound } from 'lucide-react'
import { api, jsonPost, type Session } from './api'
import { useResource, useAction } from './resource'
import { CardTitle, Notice, Title } from './ui'
import { useWorkspace } from './workspace'

export function Login({ onLogin, logo }: { onLogin: () => void, logo: ReactNode }) {
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [info, setInfo] = useState('')
  const [username, setUsername] = useState('')
  const password = useRef<HTMLInputElement>(null)
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname)

  async function submit(event: FormEvent<HTMLFormElement>, keyOnly = false) {
    event.preventDefault()
    if (busy) return
    const form = event.currentTarget
    const fields = new FormData(form)
    const signup = !keyOnly && mode === 'signup'
    const payload = keyOnly ? { key: String(fields.get('key')).trim() } : {
      username: String(fields.get('username')).trim(), password: String(fields.get('password')),
    }
    if (keyOnly) form.reset()
    else if (password.current) password.current.value = ''
    setBusy(true)
    setError('')
    setInfo('')
    try {
      await api(signup ? '/signup' : '/session', jsonPost(payload))
      if (signup) {
        setMode('login')
        requestAnimationFrame(() => password.current?.focus())
        setInfo('계정을 만들었습니다. 새 계정으로 로그인해 주세요.')
      } else {
        onLogin()
      }
    } catch (failure) {
      setError((failure as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return <main className="login"><section className="card login-card">
    {logo}
    <h1>{mode === 'signup' ? '회원가입' : '워크스페이스 로그인'}</h1>
    {mode==='login' && <a className="button secondary demo-start" href="/demo">로그인 없이 체험하기 <ArrowRight size={16}/></a>}
    {local && mode === 'login' && <details className="login-help">
      <summary>내 PC 관리자 시작 · <span>로컬 관리자 키로 로그인</span></summary>
      <p>이 PC에서 직접 설치했다면 가상 환경을 활성화한 터미널에서 <code>sitelens operator-key</code>로 관리자 키를 확인하세요. 관리자 계정은 별도 검사 키가 필요 없습니다. 키를 다른 사람에게 보내지 마세요.</p>
      <form onSubmit={event => void submit(event, true)}>
        <label htmlFor="local-admin-key">로컬 관리자 키</label>
        <div className="input-icon"><KeyRound size={17} /><input id="local-admin-key" name="key" type="password"
          autoComplete="off" required maxLength={128} /></div>
        <button className="button secondary" disabled={busy}>관리자 로그인</button>
      </form>
    </details>}
    <p className="muted">공유 워크스페이스 회원은 개인 계정으로 로그인한 뒤 계정과 권한에서 공용 검사 키를 요청하고 등록하세요.</p>
    <form key={mode} onSubmit={event => void submit(event)}>
      <label htmlFor="account-username">사용자 이름</label>
      <div className="input-icon"><UserRound size={17} /><input id="account-username" name="username" value={username} onChange={e => setUsername(e.target.value)}
        autoComplete="username" required minLength={3} maxLength={40} pattern="[A-Za-z0-9_.\-]+" /></div>
      <label htmlFor="account-password">비밀번호</label>
      <div className="input-icon"><KeyRound size={17} /><input ref={password} id="account-password" name="password" type="password"
        autoComplete={mode === 'signup' ? 'new-password' : 'current-password'} required minLength={mode === 'signup' ? 12 : 1} maxLength={128} /></div>
      {mode === 'signup' && <p className="muted">사용자 이름은 영문·숫자와 점, 밑줄, 하이픈으로 3~40자입니다. 비밀번호는 12자 이상입니다.</p>}
      {info && <Notice>{info}</Notice>}
      {error && <Notice error>{error}</Notice>}
      <button className="button primary" disabled={busy}>{busy ? '처리 중…' : mode === 'signup' ? '계정 만들기' : '로그인'}<ArrowRight size={16} /></button>
    </form>
    <button className="button text-button" type="button" disabled={busy} onClick={() => {
      setMode(mode === 'signup' ? 'login' : 'signup')
      setError('')
      setInfo('')
    }}>{mode === 'signup' ? '로그인으로 돌아가기' : '회원가입'}</button>
  </section></main>
}

type ScanKey = { configured?: boolean, version?: string, expires_at?: number | null }

function expiresText(value: number | null | undefined) {
  return value == null ? '만료 시각 미설정' : new Intl.DateTimeFormat('ko-KR', {
    dateStyle: 'medium', timeStyle: 'short',
  }).format(new Date(value * 1000))
}

function ScanKeyAdmin() {
  const [refresh, setRefresh] = useState(0)
  const { data: status, error: statusError } = useResource<ScanKey>('/admin/scan-key', refresh)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [issued, setIssued] = useState<(ScanKey & { key: string }) | null>(null)
  const [copied, setCopied] = useState(false)

  return <section className="card padded">
    <CardTitle icon={LockKeyhole} title="공용 검사 키 관리" description="회원에게 검사 권한을 발급하는 키입니다. 교체하면 이전 키와 해당 권한이 만료됩니다." />
    {statusError && <Notice error>{statusError}</Notice>}
    {status && <p className="muted">{status.configured ? `키 버전 ${status.version?.slice(0, 12)} · ${expiresText(status.expires_at)}` : '발급된 검사 키가 없습니다.'}</p>}
    <form onSubmit={async event => {
      event.preventDefault()
      if (busy) return
      const form = event.currentTarget
      const fields = new FormData(form)
      setBusy(true)
      setError('')
      setIssued(null)
      setCopied(false)
      try {
        setIssued(await api<ScanKey & { key: string }>('/admin/scan-key/rotate', jsonPost({ valid_days: Number(fields.get('days')) })))
        form.reset()
        setRefresh(value => value + 1)
      } catch (failure) {
        setError((failure as Error).message)
      } finally {
        setBusy(false)
      }
    }}>
      <label htmlFor="scan-key-days">유효 일수</label>
      <input className="field" id="scan-key-days" name="days" type="number" min={1} max={365} defaultValue={30} required />
      {status?.configured && <label className="checkbox"><input type="checkbox" required />이전 키와 그 권한을 만료합니다.</label>}
      <button className="button primary" disabled={busy || !status}>{busy ? '발급 중…' : status?.configured ? '검사 키 교체' : '검사 키 발급'}</button>
    </form>
    {error && <Notice error>{error}</Notice>}
    {issued && <div className="key-output">
      <Notice>이 화면에서만 새 키를 확인할 수 있습니다.</Notice>
      <label htmlFor="issued-scan-key">새 공용 검사 키</label>
      <input className="field" id="issued-scan-key" readOnly value={issued.key} onFocus={event => event.currentTarget.select()} />
      <div className="actions">
        <button type="button" className="button secondary" onClick={async () => {
          try {
            await navigator.clipboard.writeText(issued.key)
            setCopied(true)
          } catch {
            setError('키 입력란에서 직접 복사해 주세요.')
          }
        }}>{copied ? '복사됨' : '키 복사'}</button>
        <button type="button" className="button secondary" onClick={() => setIssued(null)}>키 숨기기</button>
      </div>
    </div>}
  </section>
}

type KeyRequest = { requested_at: string, handled_at: string | null }
function KeyRequests({ admin }: { admin: boolean }) {
  const action = useAction()
  const [refresh, setRefresh] = useState(0)
  const reload = () => setRefresh(n => n + 1)
  const own = useResource<KeyRequest | null>(admin ? null : '/scan-key-requests/me', refresh, 8000)
  const inbox = useResource<{user_id: string, username: string, requested_at: string}[]>(admin ? '/admin/scan-key-requests' : null, refresh, 8000)
  const last = (admin ? inbox : own).checkedAt
  return <section className="card padded"><h2>{admin ? '검사 키 요청함' : '검사 키 요청'}</h2>
    <div className="actions"><button type="button" className="button secondary" onClick={reload}>새로고침</button>
      <small>{last ? '마지막 확인 ' + new Date(last).toLocaleTimeString('ko-KR') : '갱신 시각 없음'} · 8초마다 확인</small></div>
    {admin ? <><p>요청자에게 공용 키를 별도로 전달한 후 처리 완료로 표시하세요.</p>
      {inbox.data?.length === 0 && <p>대기 중인 요청이 없습니다.</p>}
      {inbox.data?.map(row => <div key={row.user_id} className="actions"><strong>{row.username}</strong><small>{new Date(row.requested_at).toLocaleString('ko-KR')}</small>
        <button className="button secondary" disabled={action.busy} onClick={() => void action.run(() => api('/admin/scan-key-requests/' + row.user_id + '/handled', {method:'POST'}), reload)}>전달 완료</button></div>)}</> :
      <><p>{own.data ? own.data.handled_at ? '운영자가 키 전달을 완료했습니다. 받은 키를 등록하세요.' : '운영자 요청함에 접수됐습니다. 운영자가 전달한 키를 아래에 등록하세요.' : '운영자 요청함에 내 계정 이름으로 접수합니다.'}</p>
      <button className="button secondary" disabled={action.busy || own.data === undefined || own.data?.handled_at === null}
        onClick={() => void action.run(() => api('/scan-key-requests/me', {method:'POST'}), reload)}>운영자에게 검사 키 요청</button></>}
    {(own.error || inbox.error || action.error) && <Notice error>{own.error || inbox.error || action.error}</Notice>}
  </section>
}

export function AccessPage() {
  const navigate = useNavigate()
  const origin = useLocation().state?.returnTo
  const returnTo = typeof origin === 'string' && /^\/(?:focus|projects)(?:[/?#]|$)/.test(origin) ? origin : null
  const { session, setSession } = useWorkspace()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const admin = session.user.role === 'admin'
  return <>
    <Title label="" title="계정과 검사 권한" description={session.user.username + ' · ' + (admin ? '관리자' : '회원')} />
    {(admin || !session.scan_authorized) && <KeyRequests admin={admin} />}
    <div className="columns"><section className="card padded">
      <CardTitle icon={KeyRound} title="검사 권한" description="검사 키는 SiteLens 운영자에게 요청하세요." />
      {session.scan_authorized ? <>
        <p className="muted">{admin ? '관리자 검사 권한이 활성화되어 있습니다.' : `검사 가능 · ${expiresText(session.grant_expires_at)}`}</p>
        {!admin && <button className="button secondary" disabled={busy} type="button" onClick={async () => {
          setBusy(true)
          setError('')
          try {
            await api('/scan-grant', { method: 'DELETE' })
            setSession(await api<Session>('/session'))
          } catch (failure) {
            setError((failure as Error).message)
          } finally {
            setBusy(false)
          }
        }}>검사 권한 해제</button>}
      </> : <form onSubmit={async event => {
        event.preventDefault()
        if (busy) return
        const form = event.currentTarget
        const key = String(new FormData(form).get('key')).trim()
        form.reset()
        setError('')
        setBusy(true)
        try {
          const granted = await api<Session>('/scan-grant', jsonPost({ key }))
          setSession({...granted, session_expires_at:session.session_expires_at})
          if (returnTo) navigate(returnTo, { replace: true })
        } catch (failure) {
          setError((failure as Error).message)
        } finally {
          setBusy(false)
        }
      }}>
        <label htmlFor="scan-grant-key">공용 검사 키</label>
        <div className="input-icon"><KeyRound size={17} /><input id="scan-grant-key" name="key" type="password"
          autoComplete="off" maxLength={128} required /></div>
        <button className="button primary" disabled={busy}>{busy ? '확인 중…' : '검사 권한 등록'}</button>
      </form>}
      {error && <Notice error>{error}</Notice>}
    </section>{admin && <ScanKeyAdmin />}</div>
  </>
}
