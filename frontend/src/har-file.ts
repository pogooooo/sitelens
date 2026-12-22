export const maxBytes = 25 * 1024 * 1024

type Entry = { request?: { url?: string } }
export function address(value: unknown) {
  if (
    typeof value !== 'string' ||
    value.length > 2048 ||
    !/^https?:\/\/[^/?#]+/i.test(value) ||
    /[\s\\\x00-\x1f\x7f]/.test(value) ||
    value.split('/')[2].includes('@')
  )
    return null
  try {
    const parsed = new URL(value)
    parsed.hostname = parsed.hostname.replace(/\.+$/, '')
    if (!parsed.hostname || parsed.port === '0' || parsed.username || parsed.password) return null
    return parsed
  } catch {
    return null
  }
}

export async function inspectFile(file: File) {
  if (!file.size || file.size > maxBytes) throw new Error('비어 있지 않은 25 MiB 이하의 파일을 선택하세요.')
  const bytes = await file.arrayBuffer()
  let entries: Entry[]
  try {
    const log = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))?.log
    entries = log.entries
    if (log.version !== '1.2' || !Array.isArray(entries) || !entries.length) throw new Error()
  } catch {
    throw new Error('요청이 담긴 HAR 1.2 JSON 파일을 선택하세요.')
  }
  if (entries.length > 2000) throw new Error('요청이 2,000개를 넘습니다. 필요한 화면만 다시 기록하세요.')
  if (!crypto.subtle) throw new Error('파일 확인에는 localhost 또는 HTTPS 접속이 필요합니다.')
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  const fingerprint = Array.from(new Uint8Array(hash), (n) => n.toString(16).padStart(2, '0')).join('')
  const groups = new Map<string, number>()
  let invalid = 0
  const rows = entries.map((entry, i) => {
    const url = address(entry?.request?.url)
    if (url) groups.set(url.origin, (groups.get(url.origin) ?? 0) + 1)
    else invalid++
    return { entry, url, index: i + 1 }
  })
  return { rows, groups, fingerprint, invalid, name: file.name }
}

export type HarFile = Awaited<ReturnType<typeof inspectFile>>
export function selectedRows(file: HarFile, origins: string[], path: string | null) {
  return file.rows.filter(
    (row) => row.url && origins.includes(row.url.origin) && (path === null || row.url.pathname === path)
  )
}
export function packageHar(
  file: HarFile,
  origins: string[],
  path: string | null,
  confirmed: boolean,
  note: string
) {
  const rows = selectedRows(file, origins, path)
  if (!rows.length || origins.length > 12) throw new Error('선택한 출처와 경로를 확인해 주세요.')
  const body = JSON.stringify({
    log: {
      version: '1.2',
      entries: rows.map((row) => row.entry),
      _sitelens: {
        indices: rows.map((row) => row.index),
        total: file.rows.length,
        invalid: file.invalid,
        original_sha256: file.fingerprint,
        origins: [...new Set(rows.map((row) => row.url!.origin))],
        exact: path !== null,
        confirmed,
        note: note.trim(),
      },
    },
  })
  if (new Blob([body]).size > maxBytes) throw new Error('전송할 기록이 25 MiB를 넘습니다. 출처를 줄이세요.')
  return body
}
