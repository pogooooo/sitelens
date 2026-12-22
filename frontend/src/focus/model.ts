export type Topic = 'sql' | 'xss' | 'access'
export type Verdict = 'review' | 'unknown' | 'observed'
export type Observation = { scope?:string, statement?:string, verdict: Verdict, location: string, title: string, detail: string }
export const byteLimit = 64 * 1024
export const verdictLabels = { review: '검토 필요', unknown: '확인 불가', observed: '관찰된 방식' } as const

export const topics = {
  sql: {
    title: 'SQL 인젝션', question: 'DB 명령과 입력값을 분리했나요?',
    input: 'Python 소스', accept: '.py', scope: 'SQLite 방식만 지원합니다. 다른 드라이버나 ORM은 판정 대상에서 제외하세요. execute, executemany, executescript 호출을 읽습니다. 다른 파일의 함수나 실제 입력값의 흐름은 개발자가 확인해야 합니다.',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
    sample: 'def find_title(db, title):\n    db.execute(f"SELECT id FROM books WHERE title = \'{title}\'")\n\ndef find_title_bound(db, title):\n    db.execute("SELECT id FROM books WHERE title = ?", (title,))\n',
  },
  xss: {
    title: 'XSS', question: '사용자 입력을 화면에 어떻게 표시하나요?',
    input: 'JavaScript·TypeScript·React 소스', accept: '.js,.mjs,.cjs,.jsx,.ts,.tsx', scope: 'DOM의 HTML 삽입, 문자열 이벤트 속성, React의 직접 HTML 삽입과 텍스트 대입을 찾습니다. 데이터 출처와 정화 함수의 효과는 추가 확인이 필요합니다.',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
    sample: 'function showName(label, name) {\n  label.innerHTML = name;\n  label.textContent = name;\n}\n',
  },
  access: {
    title: '접근 권한', question: '역할별로 허용한 작업만 수행됐나요?',
    input: '권한 테스트 기록 (JSON)', accept: '.json', scope: '같은 자료와 작업에서 소유자, 다른 회원, 비회원, 관리자의 예상 결정과 관찰 기록을 비교합니다. 비어 있는 역할과 판단할 수 없는 기록도 표시합니다.',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html',
    sample: JSON.stringify([
      { resource: '문서 1', action: '읽기', role: 'owner', expected: 'allow', observed: 'allow' },
      { resource: '문서 1', action: '읽기', role: 'peer', expected: 'deny', observed: 'allow' },
      { resource: '문서 1', action: '읽기', role: 'guest', expected: 'deny', observed: 'unknown' },
    ], null, 2),
  },
} as const

export function isTopic(value: string | undefined): value is Topic {
  return value === 'sql' || value === 'xss' || value === 'access'
}
