import { StrictMode, useEffect, useState } from 'react'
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
import './style.css'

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
  const grantExpired = session.grant_expires_at !== null && session.grant_expires_at * 1000 <= Date.now()
  const currentSession = grantExpired ? { ...session, scan_authorized: false } : session
  return <div className="shell">
    <aside className="sidebar">
      <Link to="/projects" className="brand-link"><Logo /></Link>
      <nav aria-label="워크스페이스">
        <span className="nav-caption">워크스페이스</span>
        <NavLink to="/projects"><FolderKanban size={18} /> 프로젝트</NavLink>
        <NavLink to="/focus"><ScanLine size={18} /> 집중 점검</NavLink>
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
        <FocusDraftProvider key={session.user.id}><Outlet context={{ health, session: currentSession, setSession }} /></FocusDraftProvider>
      </main>
    </div>
  </div>
}

function App() {
  const [access, setAccess] = useState<'loading' | 'guest' | 'authenticated' | 'unavailable'>('loading')
  const [session, setSession] = useState<Session | null>(null)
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
  if (access === 'loading') return <main className="login" role="status">워크스페이스를 불러오는 중…</main>
  if (access === 'unavailable') return <main className="login">
    <section className="card login-card">
      <Logo />
      <h1>워크스페이스에 연결할 수 없습니다</h1>
      <p className="notice error" role="alert">서비스가 준비되면 다시 시도해 주세요.</p>
      <button className="button primary" type="button" onClick={refreshSession}>다시 시도</button>
    </section>
  </main>
  if (access === 'guest' || !session) return <Login onLogin={refreshSession} logo={<Logo />} />
  async function logout() {
    await api('/session', { method: 'DELETE' })
    setSession(null)
    setAccess('guest')
  }
  return <Routes>
    <Route element={<Layout session={session} setSession={setSession} logout={logout} />}>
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
      <Route path="*" element={<Navigate to="/projects" replace />} />
    </Route>
  </Routes>
}

createRoot(document.getElementById('root')!).render(<StrictMode><BrowserRouter><App /></BrowserRouter></StrictMode>)
