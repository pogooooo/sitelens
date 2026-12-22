import { useState } from 'react'
import {
  ArrowUpRight,
  ArrowRight,
  FileDown,
  Fingerprint,
  ScanLine,
  ChevronRight,
  BookOpen,
  GitCompare,
  Check,
  FileClock,
} from 'lucide-react'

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
    text: '이전 계정 화면 응답에서 다른 사이트가 화면을 프레임에 넣는 동작을 제한하는 설정을 확인하지 못했습니다.',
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
  const [index, pick] = useState(0)
  const [view, show] = useState(0)
  const item = rows[index]
  const tabs = [
    { name: '증거 비교', icon: GitCompare },
    { name: '설명 예시', icon: BookOpen },
    { name: '재확인 방법', icon: FileClock },
  ]
  return (
    <div className="demo">
      <header>
        <div>
          <strong>
            <ScanLine size={22} /> SiteLens
          </strong>
          <span>읽기 전용 체험</span>
          <a href={portable ? 'https://github.com/pogooooo/sitelens' : '/projects'}>
            {portable ? 'GitHub' : '워크스페이스 로그인'} <ArrowUpRight size={15} />
          </a>
        </div>
      </header>
      <main>
        <div className="demo-title">
          <div>
            <small>예제 쇼핑몰　/　두 시점의 브라우저 기록</small>
            <h1>수정 후 달라진 점</h1>
            <p>합성 기록 12건씩을 비교한 예시입니다. 실제 검사나 AI 호출 없이 체험할 수 있습니다.</p>
          </div>
          <button className="button primary" onClick={exportDemo}>
            <FileDown size={16} />
            예제 보고서 저장
          </button>
        </div>
        <div className="demo-summary">
          <section>
            <div>
              <small>비교 대상</small>
              <strong>
                3<em>개 규칙</em>
              </strong>
            </div>
            <div className="color-track" aria-hidden="true">
              <i />
              <i />
              <i />
            </div>
          </section>
          {rows.map((r, i) => (
            <button
              key={r.id}
              className={r.tone}
              aria-pressed={index === i}
              onClick={() => {
                pick(i)
                show(0)
              }}
            >
              <small>
                <i />
                {r.status}
              </small>
              <strong>
                1 <em>건</em>
              </strong>
              <ChevronRight size={16} />
            </button>
          ))}
        </div>
        <div className="demo-grid">
          <section>
            <h2>검토할 항목</h2>
            <p>항목을 선택해 근거를 확인하세요.</p>
            <div className="demo-list">
              {rows.map((r, i) => (
                <button
                  className={r.tone}
                  aria-pressed={index === i}
                  key={r.id}
                  onClick={() => {
                    pick(i)
                    show(0)
                  }}
                >
                  <span>
                    <small>
                      {r.severity} · {r.id}
                    </small>
                    <b>{r.status}</b>
                  </span>
                  <strong>{r.name}</strong>
                  <code>GET {r.path}</code>
                </button>
              ))}
            </div>
          </section>
          <section className="demo-focus" aria-live="polite">
            <div className="demo-rule">
              <Fingerprint size={22} />
              <small>
                규칙 {item.id}　·　기준 HAR #{item.index}
              </small>
            </div>
            <h2>{item.name}</h2>
            <div className="demo-nav">
              {tabs.map(({ name, icon: Icon }, i) => (
                <button key={name} aria-pressed={view === i} onClick={() => show(i)}>
                  <Icon size={15} />
                  {name}
                </button>
              ))}
            </div>
            {view === 0 ? (
              <>
                <div className="two-runs">
                  {[item.old, item.now].map((value, i) => (
                    <div key={i}>
                      <small>{i ? '수정 후' : '수정 전'} · HTTP 200</small>
                      <code>{value}</code>
                    </div>
                  ))}
                </div>
                <div className={'conclusion ' + item.tone}>
                  <strong>{item.status}</strong>
                  <p>{item.retest}</p>
                </div>
              </>
            ) : view === 1 ? (
              <div className="demo-prose">
                <h3>관찰 내용</h3>
                <p>{item.text}</p>
                <h3>확인할 설정</h3>
                <p>{item.action}</p>
                <a href={sourceUrl(item.source)} target="_blank" rel="noreferrer">
                  OWASP 공식 문서 열기 <ArrowUpRight size={14} />
                </a>
                <small>미리 작성한 설명 예시입니다.</small>
              </div>
            ) : (
              <div className="demo-prose">
                <h3>같은 조건에서 다시 확인</h3>
                <p>{item.retest}</p>
                <p>같은 화면과 계정, 응답 상태를 확인하고 필요한 헤더가 빠지지 않았는지 살펴보세요.</p>
              </div>
            )}
            <div className="demo-next">
              <span>
                <Check size={15} />
                외부 전송 없음
              </span>
              <button
                onClick={() => {
                  if (view === 2) {
                    pick((index + 1) % rows.length)
                    show(0)
                  } else show(view + 1)
                }}
              >
                {view === 2 ? '다음 항목' : tabs[view + 1].name + ' 보기'} <ArrowRight size={15} />
              </button>
            </div>
          </section>
        </div>
      </main>
    </div>
  )
}
