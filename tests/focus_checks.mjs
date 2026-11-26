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
