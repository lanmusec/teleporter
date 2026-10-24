import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const packageRoot = path.resolve(scriptDir, '..')
const repoRoot = path.resolve(packageRoot, '..', '..')
const name = process.platform === 'win32' ? 'tporter-helper.exe' : 'tporter-helper'
const candidates = [
  process.env.TPORTER_HELPER_BIN,
  path.join(repoRoot, 'porter', 'bin', name),
].filter(Boolean)

const source = candidates.find((p) => fs.existsSync(p))
if (!source) {
  console.error(
    `未找到 helper 二进制；请先运行 make build，或设置 TPORTER_HELPER_BIN。查找路径：\n${candidates.join('\n')}`,
  )
  process.exit(1)
}
const destDir = path.join(packageRoot, 'resources', 'helper')
fs.mkdirSync(destDir, { recursive: true })
const dest = path.join(destDir, name)
fs.copyFileSync(source, dest)
if (process.platform !== 'win32') fs.chmodSync(dest, 0o755)
console.log(`staged ${source} -> ${dest}`)
