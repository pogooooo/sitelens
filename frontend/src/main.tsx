import { LayoutDashboard, PackageOpen } from 'lucide-react'
import { Dashboard } from './board'
import { Inventory } from './inventory'
import { Demo } from './demo'
import { StrictMode, useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, NavLink, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { Activity, BookOpen, FolderKanban, History, ScanLine, ShieldCheck, UserRound } from 'lucide-react'
import { api, ApiError, type Health, type Session } from './api'
import { AccessPage, Login } from './auth'
import { KnowledgePage } from './knowledge'
import { FocusPage } from './focus-page'
import { FocusDraftProvider } from './focus/drafts'
import { ActivityPage, FindingPage, ProjectPage, ProjectsPage, RunPage, RulesPage } from './pages'
import { useResource } from './resource'
import { ComparePage } from './run-workflow'
import { HarDrafts } from './har-tools'
import './style.css'
import './review.css'
import './portfolio.css'

function Logo() {
  return <div className="brand">
    <span className="brand-icon"><ScanLine size={23} strokeWidth={2.4} /></span>
    <span>SiteLens<small>보안 검사 워크스페이스</small></span>
  </div>
}

function Layout({ session, setSession, logout }: { session: Session, setSession: (session: Session) => void, logout: () => Promise<void> }) {
  const [logoutError, setLogoutError] = useState('')
  const [loggingOut, setLoggingOut] = useState(false)
  const focus = useLocation().pathname.startsWith('/focus')
  const { data: health, error: healthError } = useResource<Health>('/health/ready', 0, 8000)
  const [offline, setOffline] = useState(false)
  const sequence = useRef(0)
  async function refresh() {
    const request = ++sequence.current
    try {
      const latest = await api<Session>('/session', { cache: 'no-store' })
      if (request!==sequence.current) return false
      if (latest.user.id !== session.user.id) {
        window.dispatchEvent(new Event('session-expired'))
        return false
      }
      setSession(latest)
      setOffline(false)
      return latest.scan_authorized
    } catch (err) {
      if (request!==sequence.current) return false
      if (err instanceof ApiError && err.status === 401) window.dispatchEvent(new Event('session-expired'))
      setOffline(true)
      return false
    }
  }
  async function checkGrant() {
    if (!(await refresh())) throw new Error('현재 검사 권한을 확인할 수 없습니다. 연결과 검사 키를 확인하세요.')
  }
  useEffect(() => {
    const update = () => { if (!document.hidden) void refresh() }
    const timer = setInterval(update, 8000)
    window.addEventListener('focus', update)
    document.addEventListener('visibilitychange', update)
    return () => {
      sequence.current++
      clearInterval(timer)
      window.removeEventListener('focus', update)
      document.removeEventListener('visibilitychange', update)
    }
  }, [session.user.id])
  const minutes = session.session_expires_at && Math.ceil((session.session_expires_at * 1000 - Date.now()) / 60000)
  const grantExpired = session.grant_expires_at !== null && session.grant_expires_at * 1000 <= Date.now()
  const currentSession = offline || grantExpired ? { ...session, scan_authorized: false } : session
  return <div className="shell">
    <aside className="sidebar">
      <Link to="/projects" className="brand-link"><Logo /></Link>
      <nav aria-label="워크스페이스">
        <span className="nav-caption">워크스페이스</span>
        <NavLink to="/dashboard"><LayoutDashboard size={18}/> 대시보드</NavLink>
        <NavLink to="/projects"><FolderKanban size={18} /> 프로젝트</NavLink>
        <NavLink to="/focus"><ScanLine size={18} /> 집중 점검</NavLink>
        <NavLink to="/dependencies"><PackageOpen size={18}/> 의존성</NavLink>
        <NavLink to="/rules"><ShieldCheck size={18} /> 검사 규칙</NavLink>
        <NavLink to="/knowledge"><BookOpen size={18} /> 공식 자료</NavLink>
        <NavLink to="/activity"><History size={18} /> 활동 기록</NavLink>
        <NavLink to="/access"><UserRound size={18} /> 계정과 권한</NavLink>
      </nav>
      <div className="sidebar-footer"><span className="sidebar-dot" /> 보안 검사 워크스페이스 <small>v0.2</small></div>
    </aside>
    <div className="main-column">
      <header className="topbar">
        <span className="breadcrumb"><Activity size={16} /> 보안 검사 콘솔</span>
        <div className="top-actions">
          <span className={focus || health?.har_ready ? 'pill green' : 'pill neutral'}><span className="dot" />
            {focus ? '브라우저 내 점검' : healthError ? '준비 상태 확인 실패' : health?.har_ready ? 'ZAP 준비됨' : 'ZAP 준비 대기'}
          </span>
          <button className="button text-button" disabled={loggingOut} onClick={async () => {
            setLogoutError('')
            setLoggingOut(true)
            try {
              sequence.current++
              await logout()
            } catch {
              setLogoutError('로그아웃에 실패했습니다. 다시 시도해 주세요.')
            } finally {
              setLoggingOut(false)
            }
          }}>로그아웃</button>
        </div>
      </header>
      <main className="content">
        {logoutError && <p className="notice error" role="alert">{logoutError}</p>}
        {offline && <p className="notice error" role="alert">검사 권한 동기화 실패 · 연결을 확인하세요. <button className="button secondary" onClick={() => void refresh()}>다시 확인</button></p>}
        {minutes != null && minutes <= 5 && <p className="notice" role="status">로그인 만료까지 약 {Math.max(0, minutes)}분 · 같은 탭에서 다시 로그인하면 집중 점검과 HAR 선택을 이어갈 수 있습니다. 새로고침하거나 로그아웃하면 지워집니다.</p>}
        <Outlet context={{ health, session: currentSession, setSession, checkGrant }} />
      </main>
    </div>
  </div>
}

function App() {
  const [access, setAccess] = useState<'loading' | 'guest' | 'authenticated' | 'unavailable'>('loading')
  const [session, setSession] = useState<Session | null>(null)
  const [draftOwner, keepFor] = useState('')
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    const expire = () => {
      setSession(null)
      setAccess('guest')
    }
    const expireGrant = () => setSession(value => value ? { ...value, scan_authorized: false, grant_expires_at: null } : value)
    window.addEventListener('session-expired', expire)
    window.addEventListener('scan-grant-expired', expireGrant)
    api<Session>('/session', { signal: controller.signal }).then(value => {
      if (!controller.signal.aborted) {
        keepFor(value.user.id)
        setSession(value)
        setAccess('authenticated')
      }
    }).catch(error => {
      if (!controller.signal.aborted) setAccess(error instanceof ApiError && error.status === 401 ? 'guest' : 'unavailable')
    })
    return () => {
      controller.abort()
      window.removeEventListener('session-expired', expire)
      window.removeEventListener('scan-grant-expired', expireGrant)
    }
  }, [attempt])
  function refreshSession() {
    setAccess('loading')
    setAttempt(value => value + 1)
  }
  return <FocusDraftProvider key={draftOwner}><HarDrafts>{render()}</HarDrafts></FocusDraftProvider>
  function render() {
    if (access === 'loading') return <main className="login" role="status">워크스페이스를 불러오는 중…</main>
    if (access === 'unavailable') return <main className="login">
      <section className="card login-card">
        <Logo />
        <h1>워크스페이스에 연결할 수 없습니다</h1>
        <p className="notice error" role="alert">서비스가 준비되면 다시 시도해 주세요.</p>
        <button className="button primary" type="button" onClick={refreshSession}>다시 시도</button>
      </section>
    </main>
    if (access === 'guest' || !session) return <Login onLogin={refreshSession} logo={<><Logo />{draftOwner && <p className="notice" role="alert">로그인이 만료됐습니다. 이 탭에서 같은 계정으로 로그인하면 작성 중인 자료가 복원됩니다. 다른 계정으로 로그인하면 삭제됩니다.</p>}</>} />
    async function logout() {
      await api('/session', { method: 'DELETE' })
      keepFor('')
      setSession(null)
      setAccess('guest')
    }
    return <Routes>
      <Route element={<Layout session={session} setSession={setSession} logout={logout} />}>
        <Route path="/dashboard" element={<Dashboard/>}/>
        <Route path="/dependencies" element={<Inventory/>}/>
        <Route path="/projects" element={<ProjectsPage />} />
        <Route path="/focus" element={<Navigate to="/focus/sql" replace />} />
        <Route path="/focus/:topic" element={<FocusPage />} />
        <Route path="/projects/:id/setup" element={<ProjectPage />} />
        <Route path="/runs/:id" element={<RunPage />} />
        <Route path="/runs/:id/compare" element={<ComparePage />} />
        <Route path="/findings/:id" element={<FindingPage />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/knowledge" element={<KnowledgePage />} />
        <Route path="/activity" element={<ActivityPage />} />
        <Route path="/access" element={<AccessPage />} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>
    </Routes>
  }
}

createRoot(document.getElementById('root')!).render(<StrictMode><BrowserRouter>{window.location.pathname.replace(/\/$/,'')==='/demo'?<Demo/>:<App />}</BrowserRouter></StrictMode>)
