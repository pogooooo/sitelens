import type { Topic, Verdict } from './model'

export type Counts = Partial<Record<Verdict, number>>
export type ControlCase = { name: string, source: string, expected: Counts }
const matchingRoles = [
  { role: 'owner', expected: 'allow', observed: 'allow' },
  { role: 'peer', expected: 'deny', observed: 'deny' },
  { role: 'guest', expected: 'deny', observed: 'deny' },
  { role: 'admin', expected: 'allow', observed: 'allow' },
]
function matrix(role?: string, change?: { expected?: string, observed?: string } | 'missing') {
  return JSON.stringify(matchingRoles.filter(row => row.role !== role || change !== 'missing').map(row =>
    ({ resource: '예제 문서', action: '읽기', ...row, ...(row.role === role && typeof change === 'object' ? change : {}) })), null, 2)
}
export const controlCases: Record<Topic, ControlCase[]> = {
  sql: [
    { name: '물음표에 값 바인딩', source: 'db.execute("SELECT title FROM books WHERE id=?", (book_id,))', expected: { observed: 1 } },
    { name: '이름 있는 값 바인딩', source: 'db.execute("SELECT title FROM books WHERE id=:id", {"id": book_id})', expected: { observed: 1 } },
    { name: 'f 문자열로 값 삽입', source: 'db.execute(f"SELECT {column} FROM books")', expected: { review: 1 } },
    { name: '문자열 덧셈', source: 'db.execute("SELECT title FROM " + table)', expected: { review: 1 } },
    { name: '퍼센트 서식', source: 'db.execute("SELECT %s FROM books" % column)', expected: { review: 1 } },
    { name: 'format으로 문장 조립', source: 'query = "SELECT {} FROM books".format(column)\ndb.execute(query)', expected: { review: 1 } },
    { name: '자리표시자의 값 누락', source: 'db.execute("SELECT title FROM books WHERE id=?")', expected: { review: 1 } },
    { name: '여러 행의 값 분리', source: 'db.executemany("INSERT INTO books(title) VALUES (?)", titles)', expected: { observed: 1 } },
    { name: '고정 스크립트', source: 'db.executescript("SELECT 1; SELECT 2;")', expected: { observed: 1 } },
    { name: '다른 함수가 반환한 SQL', source: 'db.execute(make_query())', expected: { unknown: 1 } },
  ],
  xss: [
    { name: '일반 텍스트로 표시', source: 'label.textContent = name;', expected: { observed: 1 } },
    { name: '고정 HTML 표시', source: 'label.innerHTML = "<strong>완료</strong>";', expected: { observed: 1 } },
    { name: 'HTML 본문에 변수 대입', source: 'label.innerHTML = description;', expected: { review: 1 } },
    { name: '요소 전체를 HTML로 교체', source: 'label.outerHTML = card;', expected: { review: 1 } },
    { name: '인접 위치에 HTML 삽입', source: 'list.insertAdjacentHTML("beforeend", row);', expected: { review: 1 } },
    { name: '문서에 문자열 쓰기', source: 'document.write(message);', expected: { review: 1 } },
    { name: '이벤트 속성에 문자열 전달', source: 'button.setAttribute("onclick", handlerText);', expected: { review: 1 } },
    { name: 'React에서 원본 HTML 표시', source: 'const card = <section dangerouslySetInnerHTML={{__html: description}} />;', expected: { review: 1 } },
  ],
  access: [
    { name: '네 역할의 정책과 기록 일치', source: matrix(), expected: { observed: 4 } },
    { name: '다른 회원에게 비공개 자료 허용', source: matrix('peer', { observed: 'allow' }), expected: { review: 1, observed: 3 } },
    { name: '비회원에게 회원 자료 허용', source: matrix('guest', { observed: 'allow' }), expected: { review: 1, observed: 3 } },
    { name: '소유자의 정상 열람 거부', source: matrix('owner', { observed: 'deny' }), expected: { review: 1, observed: 3 } },
    { name: '관리자 정책 미정', source: matrix('admin', { expected: 'unknown' }), expected: { unknown: 1, observed: 3 } },
    { name: '다른 회원의 실제 결과 누락', source: matrix('peer', { observed: 'unknown' }), expected: { unknown: 1, observed: 3 } },
    { name: '비회원 테스트 기록 누락', source: matrix('guest', 'missing'), expected: { unknown: 1, observed: 3 } },
  ],
}
