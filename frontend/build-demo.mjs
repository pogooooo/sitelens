import { build } from 'vite'
import { mkdir, writeFile, readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const root = dirname(fileURLToPath(import.meta.url))
const output = resolve(root, 'demo-dist')
const bundle = await build({
  root,
  build: {
    write: false,
    assetsInlineLimit: 3 * 1024 * 1024,
    cssCodeSplit: false,
    rollupOptions: {
      input: resolve(root, 'src/demo-entry.tsx'),
      output: { format: 'iife', inlineDynamicImports: true },
    },
  },
})
const script = bundle.output.find((x) => x.type === 'chunk').code
const css = bundle.output
  .filter((x) => x.fileName.endsWith('.css'))
  .map((x) => x.source)
  .join('\n')
if (!css || !script) throw Error('Missing demo assets')
const license = await readFile(resolve(root, 'src/fonts/LICENSE.txt'), 'utf8')
const html =
  '<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>SiteLens · 수정 전후 비교 체험</title><style>' +
  css +
  '</style></head><body><div id="root"></div><script>' +
  script.replace(/<\\?\/script/gi, '<\\/script') +
  '</script></body></html>'
await mkdir(output, { recursive: true })
await writeFile(resolve(output, 'SiteLens-demo.html'), html + '\n<!-- ' + license.replaceAll('--', '—') + ' -->')
