import { parse } from '@babel/parser'
import type { Observation } from './model'

type AstNode = { type: string, [key: string]: unknown }
function isNode(value: unknown): value is AstNode {
  return !!value && typeof value === 'object' && 'type' in value && typeof value.type === 'string'
}
function memberName(value: unknown) {
  if (!isNode(value) || !['MemberExpression', 'OptionalMemberExpression'].includes(value.type) || !isNode(value.property)) return
  if (!value.computed && value.property.type === 'Identifier') return value.property.name
  if (value.computed && value.property.type === 'StringLiteral') return value.property.value
}
function fixedText(value: unknown) {
  return isNode(value) && (value.type === 'StringLiteral' ||
    (value.type === 'TemplateLiteral' && Array.isArray(value.expressions) && value.expressions.length === 0))
}

export function parseXssSource(source: string, filename = '') {
  const read = (jsx: boolean) => parse(source, { sourceType: 'unambiguous', plugins: jsx ? ['typescript', 'jsx'] : ['typescript'] })
  let root
  try {
    try { root = read(!/\.[cm]?ts$/i.test(filename)) } catch (error) {
      if (filename) throw error
      root = read(false)
    }
  } catch (error) {
    const loc = (error as { loc?: { line?: number } }).loc
    throw new Error((loc?.line ? loc.line + '행 근처의 ' : '') + 'JavaScript·TypeScript 문법을 확인하세요.')
  }
  if (!isNode(root)) throw new Error('소스의 구문 구조를 읽을 수 없습니다.')
  return root
}

export function inspectXss(source: string, filename = ''): Observation[] {
  const result: Observation[] = []
  const pending: [AstNode,string][] = [[parseXssSource(source, filename),'']]
  while (pending.length) {
    const [node,parent]=pending.pop()!
    const named = /Function|Method/.test(node.type) ? node.id ?? node.key :
      node.type==='VariableDeclarator' && isNode(node.init) && /Function/.test(node.init.type) ? node.id : null
    const scope = isNode(named) && typeof named.name==='string' ?
      (parent?parent+'.':'')+named.name : parent
    const statement = source.slice(Number(node.start),Number(node.end)).trim()
    const location = (node.loc as { start: { line: number } }).start.line + '행'
    const html = (title: string, value: unknown) => {
      const constant = fixedText(value)
      result.push({ location, scope, statement, verdict: constant ? 'observed' : 'review', title,
        detail: constant ? 'HTML 위치에 고정 문자열을 넣습니다. 이 관찰은 해당 대입에만 해당합니다.' :
          '값의 출처와 HTML 정화 과정을 확인하세요. 텍스트 표시에는 textContent나 React의 일반 텍스트 출력을 사용할 수 있습니다.' })
    }
    if (node.type === 'AssignmentExpression') {
      const name = memberName(node.left)
      if (name === 'innerHTML' || name === 'outerHTML') html(name + '에 HTML 대입', node.operator === '=' ? node.right : undefined)
      if (name === 'textContent') result.push({ location, scope, statement, verdict: 'observed', title: 'textContent로 값 대입',
        detail: '이 API가 텍스트를 받습니다. 대상이 일반 표시 요소인지 확인하세요. script와 style 요소에는 별도 검토가 필요합니다.' })
    } else if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const name = memberName(node.callee)
      const args = Array.isArray(node.arguments) ? node.arguments : []
      if (name === 'insertAdjacentHTML') html('insertAdjacentHTML로 HTML 삽입', args[1])
      if ((name === 'write' || name === 'writeln') && isNode(node.callee) && isNode(node.callee.object)
        && node.callee.object.type === 'Identifier' && node.callee.object.name === 'document') {
        html('document.' + name + '로 문서에 쓰기', args.length && args.every(fixedText) ? args[0] : undefined)
      }
      const attr = args[0]
      if (name === 'setAttribute' && isNode(attr) && attr.type === 'StringLiteral' && /^on\w+$/i.test(String(attr.value))) {
        result.push({ location, scope, statement, verdict: 'review', title: '이벤트 속성에 문자열 전달', detail: '이벤트 동작은 함수로 등록하고 사용자가 제공한 문자열이 실행될 수 있는 경로를 확인하세요.' })
      }
    } else if (node.type === 'JSXAttribute' && isNode(node.name) && node.name.name === 'dangerouslySetInnerHTML') {
      html('React에서 HTML 직접 삽입', undefined)
    }
    for (const child of Object.values(node).reverse()) {
      if (isNode(child)) pending.push([child,scope])
      else if (Array.isArray(child)) {
        for (let i = child.length - 1; i >= 0; i--) if (isNode(child[i])) pending.push([child[i],scope])
      }
    }
  }
  return result
}
