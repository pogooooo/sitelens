export type Package = { eco: 'npm' | 'PyPI'; name: string; version: string }
export type Advisory = Package & { id: string; cve?: string; fix: string }
const text = (v: unknown) => (typeof v === 'string' && v.trim().length <= 180 ? v.trim() : '')
const normal = (eco: string, name: string) => (eco === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name)
export const packageKey = (p: Package) => JSON.stringify([p.eco, normal(p.eco, p.name), p.version])
export const adviceKey = (a: Advisory) => JSON.stringify([packageKey(a), a.id])
function checked(eco: Package['eco'], name: unknown, version: unknown): Package {
  if (!text(name) || !text(version)) throw Error('이름이나 버전이 없는 항목이 있습니다.')
  return { eco, name: text(name), version: text(version) }
}
export function readLock(raw: string): Package[] {
  const rows = new Map<string, Package>()
  function add(p: Package) {
    rows.set(packageKey(p), p)
  }
  if (raw.trimStart().startsWith('{')) {
    const data = JSON.parse(raw)
    if (![2, 3].includes(data?.lockfileVersion) || !data.packages)
      throw Error('package-lock.json v2 또는 v3 파일을 선택하세요.')
    for (const [path, node] of Object.entries<any>(data.packages)) {
      if (!path.includes('node_modules/') || node?.link) continue
      add(checked('npm', node?.name || path.split('node_modules/').at(-1), node?.version))
    }
  } else {
    const parts = raw.split(/^\[\[package\]\][ \t]*\r?$/m)
    if (!/^version\s*=\s*1\s*$/m.test(parts.shift() || ''))
      throw Error('uv.lock v1 또는 package-lock.json을 선택하세요.')
    for (const section of parts) {
      const top = section.split(/^\[/m)[0]
      const name = /^name\s*=\s*["']([^"']+)["']/m.exec(top)?.[1]
      const version = /^version\s*=\s*["']([^"']+)["']/m.exec(top)?.[1]
      if (/^source\s*=\s*\{\s*(?:virtual|editable|directory)\s*=/m.test(top)) continue
      add(checked('PyPI', name, version))
    }
  }
  if (!rows.size || rows.size > 15000) throw Error('확인 가능한 패키지 1~15,000개가 필요합니다.')
  return Array.from(rows.values()).sort((a, b) => a.name.localeCompare(b.name))
}

export function readAdvisories(raw: string) {
  const report = JSON.parse(raw)
  const seen = new Map<string, Advisory>()
  const inspected = new Set<string>()
  function record(p: Package, alerts: unknown) {
    if (!Array.isArray(alerts)) throw Error('권고 항목 형식을 확인하세요.')
    inspected.add(packageKey(p))
    for (const alert of alerts) {
      const id = text(alert.id)
      if (!id) throw Error('권고 번호가 없습니다.')
      const aliases = Array.isArray(alert.aliases) ? alert.aliases : []
      const cve = [id, ...aliases].find((k) => typeof k === 'string' && /^CVE-\d{4}-\d{4,}$/i.test(k))
      const fixes = Array.isArray(alert.fix_versions)
        ? alert.fix_versions.map(text).filter(Boolean).slice(0, 5)
        : []
      const advice = { ...p, id, cve, fix: fixes.join(', ') }
      seen.set(adviceKey(advice), advice)
    }
  }
  if (Array.isArray(report?.dependencies)) {
    for (const dep of report.dependencies) {
      if (dep.skip_reason) continue
      record(checked('PyPI', dep.name, dep.version), dep.vulns)
    }
  } else if (Array.isArray(report?.results)) {
    for (const result of report.results) {
      if (!Array.isArray(result.packages)) throw Error('OSV 결과의 패키지 목록이 없습니다.')
      for (const entry of result.packages) {
        const p = entry.package
        if (!['npm', 'PyPI'].includes(p?.ecosystem)) continue
        record(checked(p.ecosystem, p.name, p.version), entry.vulnerabilities ?? [])
      }
    }
  } else throw Error('OSV-Scanner 또는 pip-audit의 JSON 결과를 선택하세요.')
  return { inspected, alerts: Array.from(seen.values()) }
}

export const exampleLock = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    'node_modules/example-kit': { version: '1.0.0' },
    'node_modules/example-style': { version: '2.0.0' },
  },
})
export const exampleReport = JSON.stringify({
  results: [
    {
      packages: [
        {
          package: { ecosystem: 'npm', name: 'example-kit', version: '1.0.0' },
          vulnerabilities: [{ id: 'DEMO-001' }],
        },
      ],
    },
  ],
})
