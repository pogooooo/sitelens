// Open the standalone file in a fresh, offline browser. No application server.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { chromium } = require('../frontend/node_modules/playwright-core')
;(async () => {
  const file = path.resolve(__dirname, '../frontend/demo-dist/SiteLens-demo.html')
  const browser = await chromium.launch({
    executablePath:
      process.env.SITELENS_CHROME ||
      (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
  })
  try {
    const page = await browser.newPage({ offline: true, acceptDownloads: true })
    page.setDefaultTimeout(6000)
    const errors = []
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('request', (r) => {
      if (/^https?:/.test(r.url())) errors.push('Unexpected HTTP request')
    })
    await page.goto(pathToFileURL(file).href)
    for (const width of [1366, 390]) {
      await page.setViewportSize({ width, height: 844 })
      for (let i = 0; i < 3; i++) {
        await page.locator('.demo-summary button').nth(i).click()
        for (let j = 0; j < 3; j++) {
          const tab = page.locator('.demo-nav button').nth(j)
          await tab.click()
          assert.equal(await tab.getAttribute('aria-pressed'), 'true')
          assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
        }
      }
    }
    const pending = page.waitForEvent('download')
    await page.getByRole('button', { name: '예제 보고서 저장' }).click()
    const fileOut = await pending
    assert.equal(fileOut.suggestedFilename(), 'SiteLens-example.md')
    const md = fs.readFileSync(await fileOut.path(), 'utf8')
    for (const label of ['이번에 미관찰', '다시 관찰', '비교 보류']) assert(md.includes(label), label)
    assert.deepEqual(errors, [])
    if (process.env.SITELENS_DEMO_REPORT) await fileOut.saveAs(process.env.SITELENS_DEMO_REPORT)
    console.log('Standalone HTML passed offline: 2 widths, 3 cases x 3 tabs, Markdown export, zero HTTP requests')
  } finally {
    await browser.close()
  }
})().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
