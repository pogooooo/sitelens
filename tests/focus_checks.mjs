import assert from 'node:assert/strict'
import test from 'node:test'
import { inspectSql } from '../frontend/src/focus/sql.ts'
import { inspectXss } from '../frontend/src/focus/xss.ts'
import { inspectAccess } from '../frontend/src/focus/access.ts'

for (const expression of ['f"SELECT {column}"', '"SELECT " + column', '"SELECT %s" % column',
  '"SELECT {}".format(column)', '"SELECT {c}".format_map(columns)']) {
  test('SQL composition ' + expression, () => {
    assert.deepEqual(inspectSql('db.execute(' + expression + ')').map(row => row.verdict), ['review'])
  })
}
test('multiline and adjacent assignment preserve the location', () => {
  const [row] = inspectSql('def select(db, col):\n    q = f"SELECT {col}"\n    db.execute(\n        q\n    )')
  assert.equal(row.verdict, 'review')
  assert.equal(row.location, '3행')
})
test('unknown query origin, fixed script and separate named and positional values', () => {
  const rows = inspectSql('db.execute(build_query())\ndb.executescript("SELECT 1")\ndb.executemany("SELECT :x", rows)\ndb.execute("SELECT ?", (x,))')
  assert.deepEqual(rows.map(row => row.verdict), ['unknown', 'observed', 'observed', 'observed'])
})
test('simple bindings ignore quotes and comments and detect missing or extra values', () => {
  const rows = inspectSql('db.execute("SELECT \'?\', ? /*?*/ -- ?", [name])\ndb.execute("SELECT ?")\ndb.execute("SELECT 1", [name])')
  assert.deepEqual(rows.map(row => row.verdict), ['observed', 'review', 'review'])
})
test('unknown branch and expanded arguments do not claim resolved SQL', () => {
  const rows = inspectSql('if enabled:\n    query = "SELECT 1"\ndb.execute(query)\ndb.execute(*arguments)')
  assert.deepEqual(rows.map(row => row.verdict), ['unknown', 'unknown'])
})
test('syntax errors and comments do not generate clean results', () => {
  assert.throws(() => inspectSql('db.execute('), /문법/)
  assert.deepEqual(inspectSql('# db.execute(user_input)\ntext = "db.execute(user)"'), [])
})
test('DOM and React HTML sinks include optional and computed methods', () => {
  const rows = inspectXss('n.outerHTML = value;\nn["innerHTML"] += "more";\nn?.insertAdjacentHTML("beforeend", value);\ndocument.writeln(x);\nn.setAttribute("onclick", x);\nconst view = <div dangerouslySetInnerHTML={props.html} />')
  assert.deepEqual(rows.map(row => row.verdict), Array(6).fill('review'))
  assert.equal(rows.at(-1).location, '6행')
})
test('constant HTML, plain text, unrelated writers and comments', () => {
  const rows = inspectXss('// element.innerHTML = value;\nwriter.write(data);\nnode.textContent = data;\nnode.innerHTML = "hello";')
  assert.deepEqual(rows.map(row => row.verdict), ['observed', 'observed'])
})
test('TypeScript, TSX and invalid JavaScript', () => {
  assert.equal(inspectXss('const f = <T>(v: T) => v; n.innerHTML = f(v);', 'util.ts')[0].verdict, 'review')
  assert.equal(inspectXss('const f = <T>(v: T) => v; n.innerHTML = f(v);')[0].verdict, 'review')
  assert.throws(() => inspectXss('const value = ;'), /문법/)
})
const policy = { resource: 'document', action: 'read', role: 'peer', expected: 'deny', observed: 'allow' }
test('role matrix distinguishes mismatch, missing, matching and unknown decisions', () => {
  const rows = inspectAccess(JSON.stringify([policy, { ...policy, role: 'owner', expected: 'allow' },
    { ...policy, role: 'guest', observed: 'unknown' }]))
  assert.deepEqual(rows.map(row => row.verdict), ['review', 'observed', 'unknown', 'unknown'])
  assert.match(rows[3].title, /관리자/)
})
test('separate actions have independent coverage', () => {
  const rows = inspectAccess(JSON.stringify([policy, { ...policy, action: 'edit', expected: 'allow', observed: 'deny' }]))
  assert.equal(rows.length, 8)
  assert.match(rows[1].detail, /거부되었습니다/)
})
test('ambiguous or malformed evidence is rejected', () => {
  for (const value of [[], [policy, policy], [null], [{ ...policy, observed: 'toString' }], Array(201).fill(policy)]) {
    assert.throws(() => inspectAccess(JSON.stringify(value)))
  }
  assert.throws(() => inspectAccess('{'))
})

test('named bindings and unrelated methods never get a silent pass', () => {
  const results=inspectSql([
    'job.execute("batch")',
    'db.execute("SELECT :book_id")',
    'db.execute("SELECT :book_id", {"other": 1})',
    'db.execute("SELECT :book_id, :book_id", {"book_id": 1})',
    'db.execute("SELECT :book_id", params)',
    'db.execute("SELECT %s", [x])',
    'db.execute("SELECT ?", values)',
  ].join('\n'))
  assert.deepEqual(results.map(row=>row.verdict),['unknown','review','review','observed','unknown','unknown','unknown'])
})
test('only included roles contribute to expected and missing evidence',()=>{
  const source=JSON.stringify([{resource:'doc',action:'open',role:'owner',expected:'allow',observed:'allow'},
    {resource:'doc',action:'open',role:'admin',expected:'deny',observed:'allow'}])
  const rows=inspectAccess(source,['owner','peer'])
  assert.deepEqual(rows.map(row=>row.verdict),['observed','unknown'])
  assert.equal(rows[1].title,'다른 회원 기록 없음')
})
test('only selected entries leave the browser, with original indices and digest',async()=>{
  const { inspectFile, packageHar }=await import('../frontend/src/har-file.ts')
  const {createHash}=await import('node:crypto')
  const entries=['https://example.test/excluded','file:///excluded','http://localhost:5173/a?q=1','http://127.0.0.1:5173/a','http://localhost:5173/excluded']
    .map(url=>({request:{url}}))
  const body=JSON.stringify({log:{version:'1.2',creator:{name:'excluded'},entries}})
  const file=await inspectFile(new File([body],'local.har'))
  const selected=packageHar(file,['http://localhost:5173','http://127.0.0.1:5173'],'/a',true,'memo')
  assert.equal(selected.includes('excluded'),false)
  const choice=JSON.parse(selected).log._sitelens
  assert.deepEqual(choice.indices,[3,4])
  assert.equal(choice.total,5)
  assert.equal(choice.invalid,1)
  assert.equal(choice.original_sha256,createHash('sha256').update(body).digest('hex'))
  assert.throws(()=>packageHar(file,[],null,false,''),/선택/)
  await assert.rejects(inspectFile(new File(['{}'],'invalid.har')),/HAR/)
})

import { readFileSync } from 'node:fs'
import { compareObservations, forExport } from '../frontend/src/focus/delta.ts'
import { readLock, readAdvisories, packageKey, exampleLock, exampleReport } from '../frontend/src/inventory-model.ts'

const sqlReport = code => ({topic:'sql',observations:inspectSql(code)})
test('same number of calls in a changed order shows both moves', () => {
  const a='db.execute("SELECT 1")',b='db.execute("SELECT 2")'
  assert.deepEqual(compareObservations(sqlReport(a+'\n'+b),sqlReport(b+'\n'+a)).map(d=>d.kind),['위치 이동','위치 이동'])
})
test('same call with a different adjacent binding is a change, omitted from exports', () => {
  const report=x=>sqlReport('def helper(db):\n    q = "SELECT '+x+'"\n    db.execute(q)')
  const after=report('private_marker')
  assert.deepEqual(compareObservations(report('123'),after).map(d=>d.kind),['코드 변경'])
  assert.equal(after.observations[0].scope,'helper')
  assert.doesNotMatch(JSON.stringify(after.observations.map(forExport)),/private_marker|helper|statement/)
})
test('duplicate statements do not imply a certain relocation', () => {
  const code='db.execute("SELECT 1")\ndb.execute("SELECT 1")'
  assert.deepEqual(compareObservations(sqlReport(code),sqlReport('\n'+code)).map(d=>d.kind),['비교 보류','비교 보류'])
})
test('JS output changes are compared within the same function', () => {
  const report=name=>({topic:'xss',observations:inspectXss('function view(){label.textContent='+name+'}')})
  assert.deepEqual(compareObservations(report('a'),report('b')).map(d=>d.kind),['코드 변경'])
})
test('the two repository lock files are readable without a registry', () => {
  for(const [p,eco] of [['frontend/package-lock.json','npm'],['uv.lock','PyPI']]){
    const packages=readLock(readFileSync(new URL('../'+p,import.meta.url),'utf8'))
    assert(packages.length>5)
    assert(packages.every(p=>p.eco===eco))
    assert.equal(packages.length,new Set(packages.map(packageKey)).size)
  }
})
test('npm nested duplicate, alias, link, ecosystem and version handling', () => {
  const lock=readLock(JSON.stringify({lockfileVersion:2,packages:{
    'node_modules/@org/one':{version:'1.1'},'node_modules/m/node_modules/@org/one':{version:'1.1'},
    'node_modules/x':{link:true},'node_modules/other':{name:'original',version:'1'}
  }}))
  assert.equal(lock.length,2)
  assert(lock.some(p=>p.name==='original'))
  const pkg=readLock(exampleLock)[0], {alerts, inspected}=readAdvisories(exampleReport)
  assert.equal(alerts.length,1)
  assert(inspected.has(packageKey(pkg)))
  assert(!inspected.has(packageKey({...pkg,eco:'PyPI'})))
  assert(!inspected.has(packageKey({...pkg,version:'1.0.1'})))
})
test('PyPI names normalized, skipped records excluded, aliases and fix versions preserved', () => {
  const [p]=readLock('version = 1\r\n[[package]]\r\nname = "A_B"\r\nversion = "1"')
  const {alerts,inspected}=readAdvisories(JSON.stringify({dependencies:[
    {name:'a.b',version:'1',vulns:[{id:'TEST',aliases:['CVE-2099-9999'],fix_versions:['2']}]},
    {name:'other',version:'1',skip_reason:'missing'}
  ]}))
  assert.equal(inspected.size,1)
  assert(inspected.has(packageKey(p)))
  assert.equal(alerts[0].cve,'CVE-2099-9999')
  assert.equal(alerts[0].fix,'2')
})
test('unsupported lock and malformed advisory inputs cannot appear as an all clear', () => {
  for(const s of ['{}','version = 2','{"lockfileVersion":1}'])assert.throws(()=>readLock(s))
  for(const s of ['{}','{"dependencies":[{}]}','{"results":[{}]}'])assert.throws(()=>readAdvisories(s))
})
