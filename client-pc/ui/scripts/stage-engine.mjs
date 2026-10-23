import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const packageRoot = path.resolve(scriptDir, '..')
const repoRoot = path.resolve(packageRoot, '..', '..')
const name = process.platform === 'win32' ? 'teleporter-engine.exe' : 'teleporter-engine'
const candidates = [
  process.env.TELEPORTER_ENGINE_BIN,
  path.join(repoRoot, 'bin', name),
].filter(Boolean)

const source = candidates.find((p) => fs.existsSync(p))
if (!source) {
  console.error(
    `未找到 engine 二进制；请先运行 make build，或设置 TELEPORTER_ENGINE_BIN。查找路径：\n${candidates.join('\n')}`,
  )
  process.exit(1)
}
const destDir = path.join(packageRoot, 'resources', 'engine')
fs.mkdirSync(destDir, { recursive: true })
const dest = path.join(destDir, name)
fs.copyFileSync(source, dest)
if (process.platform !== 'win32') fs.chmodSync(dest, 0o755)
console.log(`staged ${source} -> ${dest}`)
