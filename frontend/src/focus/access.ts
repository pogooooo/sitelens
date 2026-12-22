import type { Observation } from './model'

export const roles = { owner: '소유자', peer: '다른 회원', guest: '비회원', admin: '관리자' } as const
const decisions = { allow: '허용', deny: '거부', unknown: '미확인' } as const
export type Role = keyof typeof roles
type Decision = keyof typeof decisions
function hasKey<T extends object>(map: T, key: unknown): key is Extract<keyof T, string> {
  return typeof key === 'string' && Object.hasOwn(map, key)
}
function label(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 80 && value.trim().length > 0 && !/[\x00-\x1f]/.test(value)
}

export function parseAccessRecords(source: string) {
  let rows: unknown
  try { rows = JSON.parse(source) } catch { throw new Error('JSON 문법을 확인하세요. 예시에서 기록 형식을 볼 수 있습니다.') }
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 200) throw new Error('1~200개의 기록을 JSON 배열로 입력하세요.')
  const seen = new Set<string>()
  return rows.map((row, index) => {
    const prefix = '기록 ' + (index + 1)
    if (!row || !label(row.resource) || !label(row.action) || !hasKey(roles, row.role) ||
      !hasKey(decisions, row.expected) || !hasKey(decisions, row.observed)) {
      throw new Error(prefix + '의 자료, 작업, 역할, 예상값과 관찰값을 확인하세요.')
    }
    const role: Role = row.role, expected: Decision = row.expected, observed: Decision = row.observed
    const resource: string = row.resource.trim(), action: string = row.action.trim()
    const key = JSON.stringify([resource, action, role])
    if (seen.has(key)) throw new Error(prefix + '의 자료·작업·역할이 중복되었습니다. 하나의 관찰 기록을 선택하세요.')
    seen.add(key)
    return { resource, action, role, expected, observed }
  })
}

export function inspectAccess(source: string, selected = Object.keys(roles) as Role[]): Observation[] {
  const groups = new Map<string, { resource: string, action: string, roles: Set<Role> }>()
  const result: Observation[] = []
  const unexpectedAccess: Observation[] = []
  for (const [index, { resource, action, role, expected, observed }] of parseAccessRecords(source).entries()) {
    const prefix = '기록 ' + (index + 1)
    const key = JSON.stringify([resource, action])
    const group = groups.get(key) ?? { resource, action, roles: new Set<Role>() }
    group.roles.add(role)
    groups.set(key, group)
    if (!selected.includes(role)) continue
    const unknown = expected === 'unknown' || observed === 'unknown'
    const destination = expected==='deny' && observed==='allow' ? unexpectedAccess : result
    destination.push({ location: prefix + ' · ' + resource + ' · ' + action, title: roles[role] + ' · 예상 ' + decisions[expected] + ' / 관찰 ' + decisions[observed],
      verdict: unknown ? 'unknown' : expected === observed ? 'observed' : 'review',
      detail: unknown ? '권한 정책이나 관찰값을 채운 뒤 다시 비교하세요.' : expected === observed ? '제출한 기록에서 정책과 관찰이 일치합니다.' :
        expected === 'deny' ? '정책에서 거부한 동작이 허용된 기록입니다. 해당 자료와 계정의 서버 권한 검사를 확인하세요.' : '사용할 수 있어야 하는 동작이 거부되었습니다. 역할 설정과 계정 상태를 확인하세요.' })
  }
  for (const group of groups.values()) {
    for (const role of selected) if (!group.roles.has(role)) {
      result.push({ location: group.resource + ' · ' + group.action, verdict: 'unknown', title: roles[role] + ' 기록 없음',
        detail: '이 역할까지 점검하려면 예상 결정과 실제 관찰값을 추가하세요.' })
    }
  }
  return [...unexpectedAccess,...result]
}
