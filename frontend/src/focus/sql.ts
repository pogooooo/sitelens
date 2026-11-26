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

function positionalCount(node: Node, source: string) {
  if (node.name !== 'String') return
  const raw = source.slice(node.from, node.to)
  const quote = /^(?:"""|'''|"|')/.exec(raw)?.[0]
  if (!quote || raw.includes('\\')) return
  // Count only plain qmark bindings. Ignore SQL strings, quoted identifiers and comments.
  const sql = raw.slice(quote.length, -quote.length).replace(/'(?:''|[^'])*'|"(?:""|[^"])*"|\[[^\]]*\]|\x60[^\x60]*\x60|--[^\r\n]*|\/\*[\s\S]*?\*\//g, ' ')
  if (/['"\[\]\x60:@$]|\?\d|\/\*/.test(sql)) return
  return (sql.match(/\?/g) ?? []).length
}

function assess(method: string, node: Node, values: Node | undefined, source: string): Omit<Observation, 'location'> {
  const text = (value: Node | null) => value ? source.slice(value.from, value.to) : ''
  if (literal(node)) {
    if (method === 'execute') {
      const count = positionalCount(node, source)
      const items = values && ['TupleExpression', 'ArrayExpression'].includes(values.name) ? argumentsOf(values) : undefined
      const supplied = !values ? 0 : items && !items.some(i => i.name === '*') ? items.length : undefined
      if (count !== undefined && supplied !== undefined && count !== supplied) {
        return { verdict: 'review', title: '자리표시자와 값 개수가 다름',
            detail: '실행 오류 가능성 · SQL의 물음표는 ' + count + '개이고 값은 ' + supplied + '개입니다. 값의 개수를 맞춰 주세요.' }
      }
    }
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
    if (!args.length || args.some(x => ['AssignOp', '*', '**'].includes(x.name))) {
      result.push({ location, verdict: 'unknown', title: method + ' 인자 확인 필요', detail: '직접 전달된 SQL과 값 인자를 구분할 수 없습니다.' })
    } else {
      result.push({ location, ...assess(method, queryArgument(call, args[0], source), args[1], source) })
    }
  } })
  return result
}
