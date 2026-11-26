type AccessRow = { resource: string, action: string, role: string, expected: string, observed: string }
const emptyRow = (): AccessRow => ({ resource: '', action: '읽기', role: 'owner', expected: 'unknown', observed: 'unknown' })
const roles = { owner: '소유자', peer: '다른 회원', guest: '비회원', admin: '관리자' }
const decisions = { unknown: '미확인', allow: '허용', deny: '거부' }

export function readRows(text: string): AccessRow[] | null {
  if (!text.trim()) return []
  try {
    const data: unknown = JSON.parse(text)
    if (!Array.isArray(data) || data.length > 200) return null
    return data.every(r => r && typeof r.resource === 'string' && typeof r.action === 'string' &&
      Object.hasOwn(roles, r.role) && Object.hasOwn(decisions, r.expected) && Object.hasOwn(decisions, r.observed)) ? data : null
  } catch { return null }
}

export function AccessTable({ rows, change }: { rows: AccessRow[], change: (rows: AccessRow[]) => void }) {
  const visible = rows.length ? rows : [emptyRow()]
  function field(index: number, key: keyof AccessRow, value: string) {
    change(visible.map((r, i) => index === i ? { ...r, [key]: value } : r))
  }
  return <div><p>자료별로 예상한 권한과 시험에서 실제로 본 결과를 입력하세요.</p>
    <div className="permission-rows">{visible.map((row, i) => <fieldset key={i}><legend>기록 {i + 1}</legend>
      {([['resource','어떤 자료'], ['action','어떤 작업']] as const).map(([k,label]) => <label key={k}>{label}<input className="field"
        aria-label={label + ' ' + (i + 1)} maxLength={80} value={row[k]} onChange={e => field(i,k,e.target.value)} /></label>)}
      {([['role','누가',roles],['expected','예상 권한',decisions],['observed','실제 관찰',decisions]] as const).map(([k,label,choices]) =>
        <label key={k}>{label}<select className="field" aria-label={label + ' ' + (i + 1)} value={row[k]} onChange={e => field(i,k,e.target.value)}>
          {Object.entries(choices).map(([v,s]) => <option value={v} key={v}>{s}</option>)}</select></label>)}
      <button type="button" className="button text-button" aria-label={'기록 ' + (i + 1) + ' 삭제'} disabled={!rows.length}
        onClick={() => change(rows.filter((_,n) => n !== i))}>삭제</button></fieldset>)}</div>
    <button className="button secondary" disabled={visible.length >= 200} onClick={() => change([...visible, emptyRow()])}>기록 추가</button>
  </div>
}
