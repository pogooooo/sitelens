import { useState } from 'react'
import {
  ArrowRight,
  ArrowUpRight,
  BookOpen,
  Boxes,
  CircleHelp,
  FileDown,
  LayoutDashboard,
  ListChecks,
  RotateCcw,
} from 'lucide-react'
import { Dialog, Logo, EvidenceBlock, Observation, RiskMark, Stepper, useSelectedRow } from './console'

const rows = [
  {
    id: '10020',
    severity: '중간',
    path: '/account',
    name: '클릭재킹 방지 헤더',
    status: '이번에 미관찰',
    tone: 'teal',
    index: 4,
    old: 'X-Frame-Options 미기록',
    now: 'X-Frame-Options: DENY',
    text: '이번 계정 화면 응답에는 다른 화면에 삽입되는 것을 막는 X-Frame-Options 설정이 기록됐습니다. 이전 기록에서는 확인되지 않았습니다.',
    action: '계정 화면의 프레임 표시 정책을 정하고 실제 응답에 적용했는지 확인하세요.',
    retest: '같은 계정 화면을 다시 연 기록에 프레임 정책이 보입니다. 다른 경로의 설정은 따로 확인하세요.',
    source: 'Clickjacking_Defense',
  },
  {
    id: '10038',
    severity: '중간',
    path: '/catalog',
    name: '콘텐츠 보안 정책',
    status: '다시 관찰',
    tone: 'orange',
    index: 8,
    old: 'CSP 헤더 미기록',
    now: 'CSP 헤더 미기록',
    text: '상품 목록 응답에 불러올 수 있는 리소스 출처를 제한하는 콘텐츠 보안 정책 헤더가 기록되지 않았습니다.',
    action: '사용 중인 리소스 출처를 확인하고 서비스에 맞는 콘텐츠 보안 정책을 검토하세요.',
    retest: '상품 목록을 다시 열고 실제 응답 헤더와 필요한 리소스가 정상적으로 표시되는지 확인하세요.',
    source: 'Content_Security_Policy',
  },
  {
    id: '10011',
    severity: '낮음',
    path: '/session',
    name: '쿠키의 Secure 속성',
    status: '비교 보류',
    tone: 'gray',
    index: 12,
    old: 'Secure 속성 미기록',
    now: 'Set-Cookie 헤더 누락',
    text: '이전 기록에서는 쿠키에 Secure 속성이 보이지 않았습니다. 이번 파일에는 쿠키 설정 헤더 전체가 빠져 있습니다.',
    action: '시험 계정으로 쿠키 설정을 확인하세요. 쿠키 값과 인증 정보는 공유하지 마세요.',
    retest: '같은 로그인 단계에서 설정 헤더의 기록 여부를 먼저 확인하세요. 지금은 수정 여부를 판단할 수 없습니다.',
    source: 'Session_Management',
  },
]
const sourceUrl = (name: string) => 'https://cheatsheetseries.owasp.org/cheatsheets/' + name + '_Cheat_Sheet.html'
function exportDemo() {
  const lines = [
    '# SiteLens · 예제 쇼핑몰',
    '합성 자료로 만든 예제입니다. 실제 사이트 검사 결과가 아닙니다.',
    '기준 12건 · 이번 12건 · 비교 대상 3개',
    ...rows.flatMap((r) => [
      '## ' + r.name + ' · ' + r.status,
      'GET ' + r.path + ' · 규칙 ' + r.id,
      '- 기준 ' + r.old,
      '- 이번 ' + r.now,
      r.text,
      r.action,
      r.retest,
      '[OWASP 참고 문서](' + sourceUrl(r.source) + ')',
    ]),
  ]
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([lines.join('\n\n')], { type: 'text/markdown;charset=utf-8' }))
  link.download = 'SiteLens-example.md'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1200)
}
export function Demo({ portable = false }: { portable?: boolean }) {
  const [index, pick] = useState(1)
  const [view, show] = useState(0)
  const [help, setHelp] = useState(false)
  const item = rows[index]
  const list = useSelectedRow(item.id, '')
  const medium = item.severity === '중간'
  const files: [string, string][] = [
    ['기준 기록', item.old],
    ['이번 기록', item.now],
  ]
  const select = (i: number) => {
    pick(i)
    show(0)
  }
  const tabs = ['증거 비교', '설명 예시', '재확인 방법']
  return (
    <div className="lens-app lens-demo">
      <header className="lens-header">
        <Logo />
        <div className="lens-crumb">
          <div>
            <Boxes size={16} />
            예제 쇼핑몰
          </div>
          <span>읽기 전용 체험</span>
        </div>
        <div className="lens-actions">
          <button className="button primary" onClick={exportDemo} aria-label="예제 보고서 저장">
            <FileDown size={16} />
            <span>예제 보고서 저장</span>
          </button>
          <a className="inline-link" href={portable ? 'https://github.com/pogooooo/sitelens' : '/projects'}>
            {portable ? 'GitHub' : '로그인'} <ArrowUpRight size={15} />
          </a>
        </div>
      </header>
      <nav className="nav-rail" aria-label="체험 도구">
        <button
          aria-label="검사 비교"
          aria-pressed={view === 0}
          className={view === 0 ? 'active' : ''}
          onClick={() => show(0)}
        >
          <LayoutDashboard size={20} />
          <span>검사 비교</span>
        </button>
        <button
          aria-label="설명 예시 열기"
          aria-pressed={view === 1}
          className={view === 1 ? 'active' : ''}
          onClick={() => show(1)}
        >
          <BookOpen size={20} />
          <span>설명 예시</span>
        </button>
        <button
          aria-label="재확인 방법 열기"
          aria-pressed={view === 2}
          className={view === 2 ? 'active' : ''}
          onClick={() => show(2)}
        >
          <RotateCcw size={20} />
          <span>재확인 방법</span>
        </button>
        <button aria-label="체험 안내 열기" onClick={() => setHelp(true)}>
          <CircleHelp size={20} />
          <span>체험 안내</span>
        </button>
      </nav>
      <main className="console-home">
        <div className="workdesk">
          <section className="queue">
            <div className="queue-controls">
              <div className="lens-between">
                <h1>
                  검토 대기열 <b>3</b>
                </h1>
                <button className="lens-icon" aria-label="예제 설명" onClick={() => setHelp(true)}>
                  <CircleHelp size={19} />
                </button>
              </div>
              <p className="sample-description">두 시점의 합성 기록을 비교합니다.</p>
              <div className="sample-scope">
                <span>
                  기준 요청 <b>12건</b>
                </span>
                <ArrowRight size={15} />
                <span>
                  이번 요청 <b>12건</b>
                </span>
              </div>
            </div>
            <div ref={list} className="queue-scroll demo-summary">
              {rows.map((r, i) => (
                <button key={r.id} className="queue-item" aria-pressed={i === index} onClick={() => select(i)}>
                  <RiskMark level={r.severity === '중간' ? 'medium' : 'low'} label={r.severity} />
                  <span className="queue-label">
                    <strong>{r.name}</strong>
                    <code>GET &nbsp;{r.path}</code>
                  </span>
                  <span className={'queue-status ' + r.tone}>{r.status}</span>
                </button>
              ))}
            </div>
            <div className="queue-pager">
              <span>
                <ListChecks size={16} />
                비교 대상 3개 · 합성 예제
              </span>
            </div>
          </section>
          <section className="inspector" key={item.id}>
            <div className="lens-between">
              <div className="lens-trail">
                <span>기준 HAR #{item.index}</span>
                <i>/</i>
                <code>ZAP {item.id}</code>
              </div>
              <Stepper previous={() => select((index + 2) % 3)} next={() => select((index + 1) % 3)} />
            </div>
            <h2>{item.name}</h2>
            <div className="lens-tags">
              <span className={'pill severity-' + (medium ? 'medium' : 'low')}>{item.severity}</span>
              <span className={'queue-status ' + item.tone}>{item.status}</span>
              <span className="tag-label">HAR 비교</span>
            </div>
            <div className="lens-tabs demo-nav">
              {tabs.map((t, i) => (
                <button key={t} aria-pressed={view === i} onClick={() => show(i)}>
                  {t}
                </button>
              ))}
            </div>
            {view === 0 ? (
              <>
                <div className="lens-request">
                  <strong>GET</strong>
                  <code>
                    https://shop.example<b>{item.path}</b>
                  </code>
                  <small>200 OK</small>
                </div>
                <EvidenceBlock title="응답 헤더 비교" lines={files} />
                <Observation title={item.status}>
                  <p>{item.text}</p>
                </Observation>
              </>
            ) : view === 1 ? (
              <>
                <Observation title="관찰 내용">
                  <p>{item.text}</p>
                </Observation>
                <Observation title="수정 방법">
                  <p>{item.action}</p>
                </Observation>
              </>
            ) : (
              <Observation title="같은 조건에서 다시 확인">
                <p>{item.retest}</p>
                <p>기록에서 경고가 사라져도 수정 여부는 직접 확인하세요.</p>
              </Observation>
            )}
            <div className="lens-footer">
              <a className="inline-link" href={sourceUrl(item.source)} target="_blank" rel="noreferrer">
                OWASP 원문 <ArrowUpRight size={16} />
              </a>
              <button
                className="button primary"
                onClick={() => (view === 2 ? select((index + 1) % 3) : show(view + 1))}
              >
                {view === 2 ? '다음 문제 보기' : tabs[view + 1] + ' 보기'} <ArrowRight size={16} />
              </button>
            </div>
          </section>
        </div>
      </main>
      {help && (
        <Dialog title="예제 쇼핑몰 점검" close={() => setHelp(false)}>
          <p>
            합성한 브라우저 기록 12건씩을 비교한 읽기 전용 예제입니다. 실제 사이트 검사와 외부 AI 호출은 실행하지
            않습니다.
          </p>
          <p>
            목록에서 항목을 선택해 두 시점의 응답과 재확인 방법을 살펴보세요. 예제 보고서에는 세 항목이 모두
            들어갑니다.
          </p>
        </Dialog>
      )}
    </div>
  )
}
