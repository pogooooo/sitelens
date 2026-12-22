import type { Observation } from './model'
import type { ReviewReport } from './drafts'

export type Difference = {
  kind: '추가' | '이전만 관찰' | '위치 이동' | '코드 변경' | '비교 보류'
  label: string
  previous?: Observation
  current?: Observation
}

export function compareObservations(before: ReviewReport, after: ReviewReport): Difference[] {
  const groups = new Map<string, { old: Observation[]; current: Observation[] }>()
  for (const [r, side] of [
    [before, 'old'],
    [after, 'current'],
  ] as const) {
    for (const item of r.observations) {
      const scope = r.topic === 'access' ? item.location.replace(/^기록 \d+ · /, '') : item.scope || '파일 최상위'
      const key = JSON.stringify([scope, item.title, item.verdict])
      const pair = groups.get(key) ?? { old: [], current: [] }
      pair[side].push(item)
      groups.set(key, pair)
    }
  }
  const delta: Difference[] = []
  for (const { old, current } of groups.values()) {
    const sample = old[0] ?? current[0]
    const label = (sample.scope ? sample.scope + ' · ' : '') + sample.title
    if (!old.length || !current.length) {
      for (const previous of old) delta.push({ kind: '이전만 관찰', label, previous })
      for (const item of current) delta.push({ kind: '추가', label, current: item })
      continue
    }
    if (after.topic === 'access') continue
    const counts = new Map<string, Observation[]>()
    for (const row of old) {
      const key = row.statement || ''
      if (!counts.has(key)) counts.set(key, [])
      counts.get(key)!.push(row)
    }
    const duplicates = new Set(
      Array.from(counts.entries())
        .filter(([, v]) => v.length > 1)
        .map(([key]) => key)
    )
    const now: Observation[] = []
    const seen = new Map<string, number>()
    for (const row of current) seen.set(row.statement || '', (seen.get(row.statement || '') || 0) + 1)
    for (const item of current) {
      const key = item.statement || ''
      const previous = counts.get(key)?.shift()
      if (!previous) {
        now.push(item)
        continue
      }
      if (previous.location !== item.location) {
        delta.push({
          label,
          kind: duplicates.has(key) || seen.get(key)! > 1 ? '비교 보류' : '위치 이동',
          previous,
          current: item,
        })
      }
    }
    const remaining = Array.from(counts.values()).flat()
    if (remaining.length === 1 && now.length === 1 && old.length === 1 && current.length === 1) {
      delta.push({ kind: '코드 변경', label, previous: remaining[0], current: now[0] })
    } else {
      for (const previous of remaining)
        delta.push({ kind: now.length ? '비교 보류' : '이전만 관찰', label, previous })
      for (const item of now) delta.push({ kind: remaining.length ? '비교 보류' : '추가', label, current: item })
    }
  }
  return delta
}

export const forExport = ({ location, title, verdict, detail }: Observation) => ({
  location,
  title,
  verdict,
  detail,
})
