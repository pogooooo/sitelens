import {
  LayoutDashboard,
  PackageOpen,
  FolderClosed,
  History,
  ScanLine,
  ShieldCheck,
  Settings,
  BookOpen,
  Menu,
  Plus,
  LogOut,
} from 'lucide-react'
import { Logo, Dialog } from './console'
import { Dashboard } from './board'
import { Inventory } from './inventory'
import { Demo } from './demo'
import { StrictMode, useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, NavLink, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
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

import './console.css'

const navigation = [
  ['/dashboard', '대시보드', LayoutDashboard],
  ['/projects', '프로젝트', FolderClosed],
  ['/focus', '집중 점검', ScanLine],
  ['/dependencies', '의존성', PackageOpen],
  ['/rules', '검사 규칙', ShieldCheck],
  ['/knowledge', '공식 자료', BookOpen],
  ['/activity', '활동 기록', History],
  ['/access', '계정과 권한', Settings],
] as const
function Navigation({ close }: { close?: () => void }) {
  return (
    <nav aria-label="워크스페이스" className={close ? 'nav-drawer' : 'nav-rail'}>
      {navigation.map(([to, label, Icon]) => (
        <NavLink key={to} to={to} aria-label={label} onClick={close}>
          <Icon size={21} />
          <span>{label}</span>
        </NavLink>
      ))}
    </nav>
  )
}

function Layout({
  session,
  setSession,
  logout,
}: {
  session: Session
  setSession: (session: Session) => void
  logout: () => Promise<void>
}) {
  const [logoutError, setLogoutError] = useState('')
  const [loggingOut, setLoggingOut] = useState(false)
  const { pathname } = useLocation()
  const focus = pathname.startsWith('/focus')
  const dashboard = pathname.replace(/\/$/, '') === '/dashboard'
  const title = dashboard
    ? '문제 검토'
    : (navigation.find(([path]) => pathname.startsWith(path))?.[1] ??
      (pathname.startsWith('/runs') ? '검사 결과' : '문제 상세'))
  const [menu, setMenu] = useState(false)
  const [projectHost, setProjectHost] = useState<HTMLDivElement | null>(null)
  useEffect(() => setMenu(false), [pathname])
  const { data: health, error: healthError } = useResource<Health>('/health/ready', 0, 8000)
  const [offline, setOffline] = useState(false)
  const sequence = useRef(0)
  async function refresh() {
    const request = ++sequence.current
    try {
      const latest = await api<Session>('/session', { cache: 'no-store' })
      if (request !== sequence.current) return false
      if (latest.user.id !== session.user.id) {
        window.dispatchEvent(new Event('session-expired'))
        return false
      }
      setSession(latest)
      setOffline(false)
      return latest.scan_authorized
    } catch (err) {
      if (request !== sequence.current) return false
      if (err instanceof ApiError && err.status === 401) window.dispatchEvent(new Event('session-expired'))
      setOffline(true)
      return false
    }
  }
  async function checkGrant() {
    if (!(await refresh())) throw new Error('현재 검사 권한을 확인할 수 없습니다. 연결과 검사 키를 확인하세요.')
  }
  useEffect(() => {
    const update = () => {
      if (!document.hidden) void refresh()
    }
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
  return (
    <div className="lens-app">
      <header className="lens-header">
        <Link to="/dashboard" aria-label="SiteLens 홈">
          <Logo />
        </Link>
        <div className="lens-crumb">
          {dashboard && <div ref={setProjectHost} />}
          <span>{title}</span>
        </div>
        <div className="lens-actions">
          <span className={'lens-health ' + (focus || health?.har_ready ? 'ready' : '')}>
            <i />
            {focus
              ? '브라우저 내 점검'
              : healthError
                ? '준비 상태 확인 실패'
                : health?.har_ready
                  ? 'ZAP 준비됨'
                  : 'ZAP 준비 대기'}
          </span>
          <Link className="button primary" to="/projects">
            <Plus size={17} />새 검사
          </Link>
          <Link
            className="lens-profile"
            to="/access"
            title={session.user.username + ' · 계정 설정'}
            aria-label="내 계정"
          >
            {session.user.username.slice(0, 1).toUpperCase()}
          </Link>
          <button
            className="lens-icon"
            aria-label="로그아웃"
            title="로그아웃"
            disabled={loggingOut}
            onClick={async () => {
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
            }}
          >
            <LogOut size={18} />
          </button>
          <button
            className="lens-icon nav-toggle"
            aria-label="메뉴 열기"
            aria-expanded={menu}
            onClick={() => setMenu(true)}
          >
            <Menu size={20} />
          </button>
        </div>
      </header>
      <Navigation />
      {menu && (
        <Dialog title="워크스페이스" close={() => setMenu(false)}>
          <Navigation close={() => setMenu(false)} />
        </Dialog>
      )}
      <main className={dashboard ? 'console-home' : 'content'}>
        {logoutError && (
          <p className="notice error" role="alert">
            {logoutError}
          </p>
        )}
        {offline && (
          <p className="notice error" role="alert">
            검사 권한 동기화 실패 · 연결을 확인하세요.{' '}
            <button className="button secondary" onClick={() => void refresh()}>
              다시 확인
            </button>
          </p>
        )}
        {minutes != null && minutes <= 5 && (
          <p className="notice" role="status">
            로그인 만료까지 약 {Math.max(0, minutes)}분 · 같은 탭에서 다시 로그인하면 집중 점검과 HAR 선택을 이어갈
            수 있습니다. 새로고침하거나 로그아웃하면 지워집니다.
          </p>
        )}
        <Outlet context={{ health, session: currentSession, setSession, checkGrant, projectHost }} />
      </main>
    </div>
  )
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
    const expireGrant = () =>
      setSession((value) => (value ? { ...value, scan_authorized: false, grant_expires_at: null } : value))
    window.addEventListener('session-expired', expire)
    window.addEventListener('scan-grant-expired', expireGrant)
    api<Session>('/session', { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) {
          keepFor(value.user.id)
          setSession(value)
          setAccess('authenticated')
        }
      })
      .catch((error) => {
        if (!controller.signal.aborted)
          setAccess(error instanceof ApiError && error.status === 401 ? 'guest' : 'unavailable')
      })
    return () => {
      controller.abort()
      window.removeEventListener('session-expired', expire)
      window.removeEventListener('scan-grant-expired', expireGrant)
    }
  }, [attempt])
  function refreshSession() {
    setAccess('loading')
    setAttempt((value) => value + 1)
  }
  return (
    <FocusDraftProvider key={draftOwner}>
      <HarDrafts>{render()}</HarDrafts>
    </FocusDraftProvider>
  )
  function render() {
    if (access === 'loading')
      return (
        <main className="login" role="status">
          워크스페이스를 불러오는 중…
        </main>
      )
    if (access === 'unavailable')
      return (
        <main className="login">
          <section className="card login-card">
            <Logo />
            <h1>워크스페이스에 연결할 수 없습니다</h1>
            <p className="notice error" role="alert">
              서비스가 준비되면 다시 시도해 주세요.
            </p>
            <button className="button primary" type="button" onClick={refreshSession}>
              다시 시도
            </button>
          </section>
        </main>
      )
    if (access === 'guest' || !session)
      return (
        <Login
          onLogin={refreshSession}
          logo={
            <>
              <Logo />
              {draftOwner && (
                <p className="notice" role="alert">
                  로그인이 만료됐습니다. 이 탭에서 같은 계정으로 로그인하면 작성 중인 자료가 복원됩니다. 다른
                  계정으로 로그인하면 삭제됩니다.
                </p>
              )}
            </>
          }
        />
      )
    async function logout() {
      await api('/session', { method: 'DELETE' })
      keepFor('')
      setSession(null)
      setAccess('guest')
    }
    return (
      <Routes>
        <Route element={<Layout session={session} setSession={setSession} logout={logout} />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/dependencies" element={<Inventory />} />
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
    )
  }
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>{window.location.pathname.replace(/\/$/, '') === '/demo' ? <Demo /> : <App />}</BrowserRouter>
  </StrictMode>
)
