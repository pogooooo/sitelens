// Node 24.4+, isolated FastAPI and Chrome. Only synthetic HAR and simulated worker output.
const path = require('node:path'),
  fs = require('node:fs'),
  { spawn, spawnSync } = require('node:child_process')
const root = path.resolve(__dirname, '..')
const screenshots = process.env.SITELENS_UI_SCREENSHOTS
const { chromium } = require(path.join(root, 'frontend/node_modules/playwright-core'))
const python =
  process.env.SITELENS_TEST_PYTHON ||
  path.join(root, process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python')
const temp = fs.mkdtempDisposableSync(path.join(require('node:os').tmpdir(), 'sitelens-review-'))
const data = temp.path
const env = {
  ...process.env,
  PYTHONPATH: path.join(root, 'backend'),
  SITELENS_DATA: data,
  SITELENS_KNOWLEDGE_DIR: process.env.SITELENS_TEST_INDEX || path.join(data, 'knowledge'),
  SITELENS_PUBLIC_ORIGIN: '',
  AI_BASE_URL: '',
  AI_API_KEY: '',
  AI_MODEL_ALIAS: '',
  NVD_API_KEY: '',
  PYTHONUTF8: '1',
  PYTHONDONTWRITEBYTECODE: '1',
}
const source =
  "import socket,uvicorn\ns=socket.socket()\ns.bind(('127.0.0.1',0))\ns.listen(32)\nprint(s.getsockname()[1],flush=True)\nuvicorn.Server(uvicorn.Config('sitelens.api:app',access_log=False,proxy_headers=False,log_level='warning')).run(sockets=[s])"
const srv = spawn(python, ['-u', '-c', source], { cwd: root, env, windowsHide: true })
srv.stderr.on('data', (b) => process.stderr.write(b))
const run = (src, ...args) => {
  let r = spawnSync(python, ['-c', src, ...args], { env, cwd: root, windowsHide: true, encoding: 'utf8' })
  if (r.status) throw Error(r.stderr)
  return r.stdout.trim()
}
let browser
;(async () => {
  const port = await new Promise((res, rej) => {
    srv.stdout.once('data', (b) => res(+b.toString().trim()))
    srv.once('exit', () => rej(Error('server exited')))
  })
  const base = 'http://127.0.0.1:' + port
  browser = await chromium.launch({
    executablePath:
      process.env.SITELENS_CHROME ||
      (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
    headless: true,
  })
  for (let i = 0; i < 60; i++) {
    try {
      if ((await fetch(base + '/api/v1/session', { signal: AbortSignal.timeout(500) })).status === 401) break
    } catch {}
    await new Promise((r) => setTimeout(r, 150))
  }
  console.log('Isolated review UI', browser.version())
  const access = async () => {
    const page = await browser.newPage({
      viewport: { width: 1366, height: 768 },
      locale: 'ko-KR',
      acceptDownloads: true,
    })
    page.setDefaultTimeout(10000)
    await page.route('**/*', (r) =>
      r
        .request()
        .url()
        .startsWith(base + '/')
        ? r.continue()
        : r.abort()
    )
    page.on('pageerror', (e) => console.log('PAGE ERROR', e.message))
    const b = (name) => page.getByRole('button', { name, exact: true }),
      l = (name) => page.getByRole('link', { name, exact: true })
    const goto = async (url) => {
      await page.goto(base + url)
      await page.waitForSelector('h1')
      await page.waitForTimeout(190)
    }
    const snap = async (id) => {
      if (screenshots) await page.screenshot({ path: path.join(screenshots, 'review-' + id + '.png') })
    }
    const txt = () => page.locator('body').innerText()
    const key = (name) => fs.readFileSync(path.join(data, name + '.key'), 'utf8').trim()
    const size = async (width, height = 820) => page.setViewportSize({ width, height })
    const stats = async (name) =>
      console.log(
        name,
        await page.evaluate(() => ({
          width: innerWidth,
          doc: document.documentElement.scrollWidth,
          h: document.body.scrollHeight,
          scroll: window.scrollY,
          over: [...document.querySelectorAll('main *')]
            .filter((x) => x.getBoundingClientRect().right > window.innerWidth + 2 && x.offsetHeight)
            .map((x) => x.tagName + x.className)
            .slice(0, 5),
        }))
      )
    const admin = async () => {
      await goto('/')
      await page.locator('summary').first().click()
      await page.locator('#local-admin-key').fill(key('operator'))
      await b('관리자 로그인').click()
      await page.waitForSelector('.lens-app')
    }
    const member = async (name = 'review.user') => {
      await goto('/')
      await b('회원가입').click()
      await page.locator('#account-username').fill(name)
      const pw = require('node:crypto').randomUUID()
      await page.locator('#account-password').fill(pw)
      await b('계정 만들기').click()
      await b('로그인').waitFor()
      await page.locator('#account-password').fill(pw)
      await b('로그인').click()
      await page.waitForSelector('.lens-app')
    }
    const grant = async () => {
      await page.locator('#scan-grant-key').fill(key('scan'))
      await b('검사 권한 등록').click()
      await page.locator('#scan-grant-key').waitFor({ state: 'detached' })
    }
    return { page, b, l, goto, snap, txt, key, size, stats, admin, member, grant }
  }
  await review({ access, base, run })
})()
  .catch((e) => {
    console.error(e.stack)
    process.exitCode = 1
  })
  .finally(async () => {
    if (browser) await browser.close()
    if (srv.exitCode === null && srv.signalCode === null) {
      await new Promise((resolve) => {
        srv.once('exit', resolve)
        srv.kill()
      })
    }
    temp.remove()
  })

const assert = require('node:assert/strict')
async function review({ access, base, run }) {
  const { page, b, l, goto, admin, size, stats, snap, key } = await access()
  const ready = () => run('from sitelens.worker import update_heartbeat\nupdate_heartbeat(True)')
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  const layout = async (name) => {
    await page.waitForTimeout(180)
    await stats(name)
    await snap(name)
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  }
  const execute = (count) =>
    run(
      [
        'from sitelens.worker import claim,execute_run',
        'from contextlib import contextmanager',
        'class Offline:',
        '    def scan(self,cb,expected,stage):',
        '        for s in ["importing","scanning","collecting"]:stage(s)',
        '        return [(n,"10020","10020-1","medium","medium",str(n),"",None) for n in sorted(expected)[:' +
          count +
          ']], {"imported":len(expected)}',
        '@contextmanager',
        'def fake(image,guard):yield (Offline(),lambda data:None)',
        'rid,_=claim()',
        'execute_run(rid,b"", "synthetic",container_factory=fake)',
      ].join('\n')
    )
  const calls = []
  const collect = (req) => {
    if (req.url().includes('/api/') || !req.url().startsWith(base + '/')) calls.push(req.url())
  }
  page.on('request', collect)
  await goto('/demo')
  await layout('demo')
  await b('설명 예시').click()
  await page.getByText('관찰 내용', { exact: true }).waitFor()
  await b('재확인 방법').click()
  await page.getByText('같은 조건에서 다시 확인').waitFor()
  await page.locator('.demo-summary button').last().click()
  await page.getByText(/Set-Cookie 헤더 누락/).waitFor()
  await size(390, 844)
  const selectedInView = async () => {
    await page.waitForFunction(() => {
      const row = document.querySelector('.queue-item[aria-pressed=true]')
      if (!row) return false
      const rect = row.getBoundingClientRect()
      return rect.left >= 0 && rect.right <= innerWidth
    })
  }
  await selectedInView()
  await layout('demo-mobile')
  const fileOut = page.waitForEvent('download')
  await b('예제 보고서 저장').click()
  assert.ok(fs.readFileSync(await (await fileOut).path(), 'utf8').includes('합성 자료'))
  page.off('request', collect)
  assert.deepEqual(calls, [])
  await goto('/')
  await layout('login')
  await admin()
  await goto('/dashboard')
  await page.getByText('첫 검사 기록을 열어보세요').waitFor()
  await layout('empty')
  await size(390, 844)
  ready()
  await goto('/projects')
  await layout('home')
  const url = 'http://127.0.0.1:5173/start'
  const api = 'http://localhost:8000'
  await page.locator('#url').fill(url + '?value=remove')
  assert.ok(await b('사이트 등록').isDisabled())
  await page.locator('#url').fill(url)
  await page.getByLabel('프로젝트 별칭').fill('로컬 메모')
  await page.getByText('이 사이트의 소유자이거나 검사 권한을 받았습니다.').click()
  await b('사이트 등록').click()
  await page.waitForURL('**/setup')
  const setup = page.url().slice(base.length)
  const entry = (u) => ({
    startedDateTime: '2026-12-22T00:00:00Z',
    request: { url: u, method: 'GET', httpVersion: 'HTTP/1.1', headers: [] },
    response: {
      status: 200,
      httpVersion: 'HTTP/1.1',
      headers: [{ name: 'Content-Type', value: 'text/html' }],
      content: { size: 2, text: 'ok' },
    },
  })
  const file = {
    name: 'review.har',
    mimeType: 'application/json',
    buffer: Buffer.from(
      JSON.stringify({
        log: {
          version: '1.2',
          comment: 'DO-NOT-SEND',
          entries: [
            entry('https://excluded.test/DO-NOT-SEND'),
            entry(url),
            entry(api + '/start'),
            entry(api + '/DO-NOT-SEND'),
            entry('file:///DO-NOT-SEND'),
          ],
        },
      })
    ),
  }
  const prepare = async () => {
    await page.getByLabel('HAR 파일 선택').setInputFiles(file)
    await page.getByText(/전체 5건 중 전송 1건/).waitFor()
    await page.getByRole('checkbox', { name: /localhost:8000/ }).check()
    await page.getByRole('checkbox', { name: /등록 경로와/ }).check()
    assert.equal(await b('분석 시작').isDisabled(), true)
    await page.getByRole('checkbox', { name: /등록 주소 외에/ }).check()
    await page.getByLabel(/검사 메모/).fill('테스트 기록')
  }
  const submit = async (count) => {
    ready()
    const request = page.waitForRequest((req) => req.url().endsWith('/har-import'))
    await b('분석 시작').click()
    const body = (await request).postData()
    assert.ok(!body.includes('DO-NOT-SEND'))
    assert.deepEqual(JSON.parse(body).log._sitelens.indices, [2, 3])
    await page.waitForURL('**/runs/**')
    execute(count)
    await page.reload()
    await page.getByRole('heading', { name: '기록에서 확인한 범위' }).waitFor()
    return page.url().slice(base.length)
  }
  await page.getByText('아직 검사한 기록이 없습니다').waitFor()
  assert.equal(await b('다음 작업').count(), 0)
  await prepare()
  await layout('upload')
  await submit(2)
  await layout('result')
  await page
    .getByRole('link', { name: /대표 증거/ })
    .first()
    .click()
  await page.getByText(/내 HAR에서/).click()
  await page
    .getByLabel('원본 HAR 대조')
    .setInputFiles({ ...file, buffer: Buffer.concat([file.buffer, Buffer.from(' ')]) })
  await page.getByText(/원본 파일과 일치하지/).waitFor()
  await page.getByLabel('원본 HAR 대조').setInputFiles(file)
  await page.getByText(/원본 일치/).waitFor()
  await layout('detail')
  await page.getByRole('heading', { name: '조치 관리' }).waitFor()
  await page.getByLabel('조치 상태', { exact: true }).selectOption('working')
  await page.getByLabel('담당자', { exact: true }).fill('테스트 담당')
  await page.getByRole('heading', { name: '조치 관리' }).evaluate((node) => node.scrollIntoView({ block: 'start' }))
  await layout('triage')
  await page.getByLabel('조치 메모').fill('PRIVATE-REVIEW-NOTE')
  await b('조치 저장').click()
  await page.getByText('저장했습니다.', { exact: true }).waitFor()
  await l('검사 결과').click()
  await l('이 결과를 기준으로 새 HAR 가져오기').click()
  await prepare()
  await submit(0)
  await b('비교 보류 2').waitFor()
  await b('비교 보류 2').evaluate((node) => node.scrollIntoView({ block: 'center' }))
  await layout('compared')
  await b('JSON 보고서 만들기').click()
  const downloadReport = page.waitForEvent('download')
  await l('JSON 내려받기').click()
  const fileContent = fs.readFileSync(await (await downloadReport).path(), 'utf8')
  assert.ok(!fileContent.includes('PRIVATE-REVIEW-NOTE'))
  assert.equal(JSON.parse(fileContent).comparison.summary.uncertain, 2)
  await goto('/dashboard')
  await page.locator('.queue-item').filter({ hasText: '테스트 담당' }).waitFor()
  await page.locator('.lens-lines').waitFor()
  await layout('board-mobile')
  await size(320, 700)
  await layout('board-small')
  const waitForSelection = async (position) => {
    const row = page.locator('.queue-item').nth(position)
    await page.waitForFunction(
      (index) => document.querySelectorAll('.queue-item')[index]?.getAttribute('aria-pressed') === 'true',
      position
    )
    const request = await row.locator('code').innerText()
    await page.locator('.lens-request code').filter({ hasText: request.split(' ')[1] }).waitFor()
  }
  await b('다음 문제').click()
  await waitForSelection(1)
  await selectedInView()
  await b('필터').click()
  await page.getByLabel('상태 필터').selectOption('working')
  await b('필터').click()
  await page.locator('.filter-narrow').filter({ hasText: '수정 중' }).waitFor()
  await b('필터 해제').click()
  await page.waitForFunction(() => document.querySelectorAll('.queue-item').length === 2)
  await size(820, 920)
  await page.locator('.lens-lines').waitFor()
  await layout('board-tablet')
  await size(1366, 900)
  await layout('board')
  await page.keyboard.press('/')
  assert.equal(
    await page.getByLabel('문제 검색', { exact: true }).evaluate((input) => input === document.activeElement),
    true
  )
  await page.getByLabel('문제 검색', { exact: true }).fill('테스트 담당')
  await page.keyboard.press('Enter')
  await page.waitForFunction(() => document.querySelectorAll('.queue-item').length === 1)
  await b('필터 해제').click()
  await page.waitForFunction(() => document.querySelectorAll('.queue-item').length === 2)
  const selected = page.locator('.queue-item[aria-pressed=true]')
  await waitForSelection(0)
  const firstText = await selected.innerText()
  await b('다음 문제').click()
  await waitForSelection(1)
  assert.notEqual(await selected.innerText(), firstText)
  await b('이전 문제').click()
  await waitForSelection(0)
  assert.equal(await selected.innerText(), firstText)
  await b('점검 요약').click()
  await page.getByRole('heading', { name: '최근 검사별 경고 수' }).waitFor()
  await layout('overview')
  await page.keyboard.press('Escape')
  await b('필터').click()
  const rowsText = await page.locator('.queue-item').allTextContents()
  assert(rowsText.some((t) => t.includes('localhost:8000')) && rowsText.some((t) => t.includes('127.0.0.1:5173')))
  await page.getByLabel('상태 필터').selectOption('working')
  await page.waitForFunction(() => document.querySelectorAll('.queue-item').length === 1)
  await page.locator('.queue-item').first().click()
  await b('재확인 방법').click()
  await page.getByRole('heading', { name: '같은 조건에서 다시 확인' }).waitFor()
  await b('조치 이력').click()
  await page.getByText('PRIVATE-REVIEW-NOTE', { exact: true }).waitFor()
  await b('응답 증거').click()
  await b('조치 관리').click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('담당자', { exact: true }).waitFor()
  assert.equal(await dialog.getByLabel('담당자', { exact: true }).inputValue(), '테스트 담당')
  await dialog.getByLabel('조치 메모').fill('BOARD-NOTE')
  await dialog.getByRole('button', { name: '조치 저장' }).click()
  await dialog.getByText('저장했습니다.', { exact: true }).waitFor()
  await b('닫기').click()
  await b('조치 이력').click()
  await page.getByText('BOARD-NOTE', { exact: true }).waitFor()
  await l('전체 증거').click()
  await page.getByText(/조치 이력 · 최근 2건/).click()
  await page.getByText('PRIVATE-REVIEW-NOTE', { exact: true }).waitFor()
  await l('문제 목록으로 돌아가기').click()
  await b('필터').click()
  await page.getByLabel('상태 필터').waitFor()
  assert.equal(await page.getByLabel('상태 필터').inputValue(), 'working')
  await goto('/dependencies')
  await b('예제로 체험').click()
  await page.getByText(/일치한 권고 1건/).waitFor()
  await page.getByLabel('example-kit 조치 상태').selectOption('재검증 필요')
  await layout('inventory')
  await size(390, 844)
  await layout('inventory-mobile')
  const savedActions = page.waitForEvent('download')
  await b('조치 이력 저장').click()
  const historyFile = await (await savedActions).path()
  await b('예제로 체험').click()
  const logInput = page.getByLabel('조치 이력 불러오기')
  await logInput.setInputFiles(historyFile)
  await page.waitForFunction(
    () => document.querySelector('[aria-label="example-kit 조치 상태"]').value === '재검증 필요'
  )
  const otherHistory = { ...JSON.parse(fs.readFileSync(historyFile, 'utf8')), example: false }
  await logInput.setInputFiles({
    name: 'other.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(otherHistory)),
  })
  await page.getByText(/현재 자료와 다른 조치 이력입니다/).waitFor()
  await goto('/projects')
  await page.locator('#url').fill(url)
  await page.getByText(/같은 주소가 있습니다/).waitFor()
  assert.ok(await b('사이트 등록').isDisabled())
  await page.getByText('별칭과 보관 설정').click()
  await b('보관함으로 이동').click()
  await page.getByText('조건에 맞는 프로젝트가 없습니다.').waitFor()
  await page.getByText('보관한 프로젝트만 보기').click()
  await page.getByText('별칭과 보관 설정').click()
  await b('목록으로 복원').click()
  await page.getByText('조건에 맞는 프로젝트가 없습니다.').waitFor()
  const id = setup.split('/')[2]
  const seed = (total) =>
    run(
      [
        'from sitelens.db import connect,now',
        'with connect(write=True) as db:',
        '    db.execute("DELETE FROM runs WHERE project_id=? AND coverage=\\x27{}\\x27",("' + id + '",))',
        '    for i in range(' + (total - 2) + '):',
        '        db.execute("INSERT INTO runs(id,project_id,state,stage,created_at,coverage,kind) VALUES(?,?,\\x27cancelled\\x27,\\x27finished\\x27,?,\\x27{}\\x27,\\x27har\\x27)",(str(i).zfill(32),"' +
          id +
          '",now()))',
      ].join('\n')
    )
  for (const count of [19, 20, 40, 21]) {
    seed(count)
    await goto(setup)
    await page.locator('.items a').last().waitFor()
    assert.equal(await page.locator('.items a').count(), Math.min(20, count))
    assert.equal(await b('다음 작업').count(), count > 20 ? 1 : 0)
    if (count === 40) {
      await b('다음 작업').click()
      await page.locator('.items a').last().waitFor()
      assert.equal(await page.locator('.items a').count(), 20)
      assert.ok(await b('다음 작업').isDisabled())
    }
    if (count === 21) {
      seed(20)
      await b('다음 작업').click()
      await page.getByText('마지막 페이지입니다').waitFor()
      await b('이전 작업').click()
      await page.locator('.items a').last().waitFor()
      assert.equal(await page.locator('.items a').count(), 20)
    }
  }
  await prepare()
  run('from sitelens.db import connect\nwith connect(write=True) as db:db.execute("DELETE FROM operator_sessions")')
  await page.evaluate(() => window.dispatchEvent(new Event('focus')))
  await page.getByText(/로그인이 만료됐습니다/).waitFor()
  await page.locator('summary').first().click()
  await page.locator('#local-admin-key').fill(key('operator'))
  await b('관리자 로그인').click()
  await page.getByText(/전체 5건 중 전송 2건/).waitFor()
  await b('메뉴 열기').click()
  await l('집중 점검').click()
  const input = page.locator('#focus-source')
  await input.fill('db.execute("SELECT :book_id")')
  await b('이 자료 점검하기').click()
  await page.getByText('이름 있는 자리표시자의 값 누락', { exact: true }).waitFor()
  await b('현재 결과를 기준으로 저장').click()
  await input.fill('db.execute("SELECT :book_id", {"book_id": value})')
  assert.ok(await b('결과 파일 내려받기').isDisabled())
  await b('이 자료 점검하기').click()
  await page.getByText(/기준 대비 달라진 관찰 항목 2개/).waitFor()
  await b('예시 불러오기').click()
  await b('예시 전으로 되돌리기').click()
  assert.ok((await input.inputValue()).includes('book_id'))
  await layout('code')
  await b('메뉴 열기').click()
  await l('공식 자료').click()
  await b('준비 상태 다시 확인').click()
  await layout('documents')
  if (process.env.SITELENS_TEST_INDEX) {
    await page.locator('#knowledge-query').fill('쿠키 HttpOnly 확인 방법')
    await b('검색').click()
    const heading = page.getByRole('heading', { name: '검사 규칙에 연결된 근거' })
    await heading.waitFor()
    await heading.evaluate((node) => node.scrollIntoView({ block: 'start' }))
    await layout('proof')
  }
  const other = await access()
  await other.member()
  await other.goto('/access')
  await other.grant()
  await other.goto('/focus/sql')
  await other.page.locator('#focus-source').fill('db.execute("SELECT 1")')
  await goto('/access')
  const confirm = page.getByRole('checkbox', { name: /이전 키와/ })
  await confirm.check()
  await b('검사 키 교체').click()
  await page.locator('#issued-scan-key').waitFor()
  assert.equal(await confirm.isChecked(), false)
  await other.b('이 자료 점검하기').click()
  await other.page.getByText(/검사 권한이 필요합니다/).waitFor()
  assert.equal(await other.page.getByRole('heading', { name: '내 자료 점검 결과' }).count(), 0)
  await b('로그아웃').click()
  await page.waitForSelector('#account-username')
  await admin()
  await goto('/focus/sql')
  assert.equal(await page.locator('#focus-source').inputValue(), '')
  await goto(setup)
  assert.equal(await page.getByText(/전체 5건 중/).count(), 0)
  await size(1280, 810)
  await goto('/projects')
  await layout('desktop')
  await goto('/rules')
  await layout('rules')
  await goto('/focus/access')
  await b('예시 불러오기').click()
  await page.getByRole('checkbox', { name: '관리자', exact: true }).uncheck()
  await b('이 자료 점검하기').click()
  await page.getByText(/제출 3건 · 대상 역할 3종 · 포함 3건 · 기록 누락 0건/).waitFor()
  await layout('permissions')
  // Same-tab expiry must not give the next account the previous user's draft.
  run('from sitelens.db import connect\nwith connect(write=True) as db:db.execute("DELETE FROM operator_sessions")')
  await page.evaluate(() => window.dispatchEvent(new Event('focus')))
  await page.getByText(/로그인이 만료됐습니다/).waitFor()
  await b('회원가입').click()
  const password = require('node:crypto').randomUUID()
  await page.locator('#account-username').fill('review.new')
  await page.locator('#account-password').fill(password)
  await b('계정 만들기').click()
  await b('로그인').waitFor()
  await page.locator('#account-password').fill(password)
  await b('로그인').click()
  await page.waitForSelector('.lens-app')
  await page.getByLabel('어떤 자료 1').waitFor()
  assert.equal(await page.getByLabel('어떤 자료 1').inputValue(), '')
  assert.equal(await page.getByRole('heading', { name: '예시 점검 결과' }).count(), 0)
  assert.deepEqual(errors, [])
  console.log('Chrome UI review assertions passed')
}
