import { parser } from '@lezer/python'
import type { Observation } from './model'

type Node = ReturnType<typeof parser.parse>['topNode']

function argumentsOf(list: Node) {
  const args: Node[] = []
  for (let node = list.firstChild; node; node = node.nextSibling) {
    if (!['(', ')', '[', ']', ',', 'Comment'].includes(node.name)) args.push(node)
  }
  return args
}

function unwrap(node: Node): Node {
  while (node.name === 'ParenthesizedExpression' && node.firstChild?.nextSibling) node = node.firstChild.nextSibling
  return node
}

function literal(node: Node): boolean {
  if (node.name === 'String' || node.name === 'FormatString' && !node.getChild('FormatReplacement')) return true
  if (node.name !== 'ContinuedString') return false
  return argumentsOf(node).every(literal)
}

// Only follow an adjacent simple assignment in the same suite. Branches and helpers stay unknown.
function queryArgument(call: Node, arg: Node, source: string) {
  const expr = unwrap(arg)
  if (expr.name !== 'VariableName' || call.parent?.name !== 'ExpressionStatement') return expr
  let prev = call.parent.prevSibling
  while (prev?.name === 'Comment') prev = prev.prevSibling
  const name = prev?.firstChild
  if (prev?.name === 'AssignStatement' && name?.name === 'VariableName'
    && name.nextSibling?.name === 'AssignOp' && name.nextSibling.nextSibling && !name.nextSibling.nextSibling.nextSibling
    && source.slice(name.from, name.to) === source.slice(expr.from, expr.to)) return unwrap(name.nextSibling.nextSibling)
  return expr
}

function plainStatement(node: Node, source: string) {
  if (node.name !== 'String') return
  const raw = source.slice(node.from, node.to)
  const quote = /^(?:"""|'''|"|')/.exec(raw)?.[0]
  if (!quote || raw.includes('\\')) return
  // Count only plain qmark bindings. Ignore SQL strings, quoted identifiers and comments.
  const sql = raw.slice(quote.length, -quote.length).replace(/'(?:''|[^'])*'|"(?:""|[^"])*"|\[[^\]]*\]|\x60[^\x60]*\x60|--[^\r\n]*|\/\*[\s\S]*?\*\//g, ' ')
  return sql.trim()
}

function namedKeys(node:Node,source:string) {
  if (node.name !== 'DictionaryExpression') return
  const keys = new Set<string>()
  for (let item=node.firstChild;item;item=item.nextSibling) {
    if (item.name === '**') return
    if (item.nextSibling?.name !== ':') continue
    const key=/^['"]([a-zA-Z_]\w*)['"]$/.exec(source.slice(item.from,item.to))
    if (!key) return
    keys.add(key[1])
  }
  return keys
}

function assess(method: string, node: Node, values: Node | undefined, source: string): Omit<Observation, 'location'> {
  const text = (value: Node | null) => value ? source.slice(value.from, value.to) : ''
  if (literal(node)) {
    const sql = plainStatement(node, source)
    if (!sql || !/^(?:select|with|insert|replace|delete|update|begin|commit|rollback|create|alter|drop|pragma|explain|savepoint|release|vacuum|attach|detach|analyze|reindex|values)\b/i.test(sql)) {
      return { verdict:'unknown', title:'SQLite 문장 여부 미확인', detail:'메서드 이름만으로는 데이터베이스 호출을 판별할 수 없습니다. 사용 중인 라이브러리와 전달하는 문장을 확인하세요.' }
    }
    if (method === 'executemany' && !values) {
      return {verdict:'review',title:'여러 행의 값 누락',detail:'실행 오류 가능성 · 반복 실행할 값 목록이 필요합니다.'}
    }
    if (method === 'execute') {
      const names=Array.from(sql.matchAll(/[:@$]([a-zA-Z_]\w*)/g), match=>match[1])
      const rest=sql.replace(/[:@$][a-zA-Z_]\w*/g,'')
      if (/['"\[\]\x60:@$]|\?\d|\/\*|%s|%\(/.test(rest) || (names.length && sql.includes('?'))) {
        return {verdict:'unknown',title:'자리표시자 형식 미지원',detail:'SQLite의 단순 물음표 또는 이름 방식만 비교합니다. 해당 드라이버 문서를 확인하세요.'}
      }
      if (names.length) {
        const keys=values ? namedKeys(values,source) : new Set<string>()
        if (!keys) return {verdict:'unknown',title:'이름에 대응하는 값 미확인',detail:'실행 시점의 사전에 필요한 값이 있는지 확인하세요.'}
        if (names.some(name=>!keys.has(name))) return {verdict:'review',title:'이름 있는 자리표시자의 값 누락',detail:'실행 오류 가능성 · SQL에서 사용한 이름을 값 사전에서 찾을 수 없습니다.'}
        return {verdict:'observed',title:'고정 문자열과 사전 키 일치',detail:'SQLite 방식에서 사용한 이름이 사전에 있습니다. 실행 성공 여부는 확인하지 않았습니다.'}
      }
      const count = (sql.match(/\?/g) ?? []).length
      const items = values && ['TupleExpression', 'ArrayExpression'].includes(values.name) ? argumentsOf(values) : undefined
      const supplied = !values ? 0 : items && !items.some(i => i.name === '*') ? items.length : undefined
      if (supplied === undefined) return {verdict:'unknown', title:'값 개수 미확인', detail:'고정 문자열을 관찰했지만 실행 시점의 인자 수를 확인할 수 없습니다.'}
      if (count !== supplied) {
        return { verdict: 'review', title: '자리표시자와 값 개수가 다름',
            detail: '실행 오류 가능성 · SQL의 물음표는 ' + count + '개이고 값은 ' + supplied + '개입니다. 값의 개수를 맞춰 주세요.' }
      }
    }
    if (method === 'executemany') return {verdict:'observed',title:'고정 문자열과 반복 인자 관찰 · 값 개수 미확인',detail:'각 행의 실제 인자 개수와 실행 결과는 확인하지 않았습니다.'}
    return { verdict: 'observed', title: values && method !== 'executescript' ? '고정 SQL과 별도 값 인자' : '고정 SQL 문장',
      detail: values && method !== 'executescript' ? 'SQL을 문자열 상수로 전달하고 값 인자를 별도로 넘겼습니다. 실제 데이터와의 대응은 DB 테스트에서 확인하세요.' : '이 호출의 SQL은 코드에 적힌 고정 문자열입니다.' }
  }
  const op = text(node.getChild('ArithOp'))
  const formatted = node.name === 'FormatString' || node.name === 'ContinuedString' ||
    (node.name === 'CallExpression' && ['format', 'format_map'].includes(text(node.firstChild?.getChild('PropertyName') ?? null)))
  if (formatted || (node.name === 'BinaryExpression' && (op === '+' || op === '%'))) {
    return { verdict: 'review', title: '실행 전 SQL 문자열 조립',
      detail: method + ' 호출에 조립된 문장을 전달합니다. 외부 입력이 값 위치에 들어가면 자리표시자로 분리하고, 테이블·열 이름은 허용 목록에서 선택하세요.' }
  }
  return { verdict: 'unknown', title: method + '의 SQL 출처 확인 필요',
    detail: '이 위치에서 완성된 문장을 확인할 수 없습니다. 변수를 만들거나 반환하는 코드까지 확인하세요.' }
}

export function parseSqlSource(source: string) {
  const tree = parser.parse(source)
  tree.iterate({ enter(ref) {
    if (ref.type.isError) throw new Error(source.slice(0, ref.from).split('\n').length + '행 근처의 Python 문법을 확인하세요.')
  } })
  return tree
}

export function inspectSql(source: string): Observation[] {
  const tree = parseSqlSource(source)
  const result: Observation[] = []
  const lineStarts = [0]
  for (let i = 0; i < source.length; i++) if (source[i] === '\n') lineStarts.push(i + 1)
  function lineAt(offset: number) {
    let low = 0, high = lineStarts.length
    while (low + 1 < high) {
      const mid = Math.floor((low + high) / 2)
      if (lineStarts[mid] <= offset) low = mid
      else high = mid
    }
    return low + 1
  }
  tree.iterate({ enter(ref) {
    if (ref.name !== 'CallExpression') return
    const call = ref.node
    const member = call.firstChild
    const prop = member?.getChild('PropertyName')
    const list = call.getChild('ArgList')
    if (member?.name !== 'MemberExpression' || !prop || !list) return
    const method = source.slice(prop.from, prop.to)
    if (!['execute', 'executemany', 'executescript'].includes(method)) return
    const args = argumentsOf(list)
    const location = lineAt(call.from) + '행'
    const parents: string[] = []
    for (let n=call.parent;n;n=n.parent) {
      if(n.name==='FunctionDefinition'||n.name==='ClassDefinition'){
        const name=n.getChild('VariableName')
        if(name)parents.unshift(source.slice(name.from,name.to))
      }
    }
    const scope=parents.join('.') || '파일 최상위'
    const expression=args[0] && queryArgument(call, args[0], source)
    const statement=source.slice(call.from,call.to).trim()+
      (expression && expression.from < call.from ? '\n참조한 값 · '+source.slice(expression.from,expression.to) : '')
    if (!args.length || args.some(x => ['AssignOp', '*', '**'].includes(x.name))) {
      result.push({ location, scope, statement, verdict: 'unknown', title: method + ' 인자 확인 필요', detail: '직접 전달된 SQL과 값 인자를 구분할 수 없습니다.' })
    } else {
      result.push({ location, scope, statement, ...assess(method, expression, args[1], source) })
    }
  } })
  return result
}
