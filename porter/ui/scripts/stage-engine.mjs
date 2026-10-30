import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const packageRoot = path.resolve(scriptDir, '..')
const repoRoot = path.resolve(packageRoot, '..', '..')
const name = process.platform === 'win32' ? 'tporter-engine.exe' : 'tporter-engine'
const candidates = [
  process.env.TPORTER_ENGINE_BIN,
  path.join(repoRoot, 'bin', name),
].filter(Boolean)

const source = candidates.find((p) => fs.existsSync(p))
if (!source) {
  console.error(
    `engine binary not found; run make build first, or set TPORTER_ENGINE_BIN. Looked in:\n${candidates.join('\n')}`,
  )
  process.exit(1)
}
const destDir = path.join(packageRoot, 'resources', 'engine')
fs.mkdirSync(destDir, { recursive: true })
// The same workspace may have staged another platform before; never bundle it.
for (const stale of ['tporter-engine', 'tporter-engine.exe']) {
  fs.rmSync(path.join(destDir, stale), { force: true })
}
const dest = path.join(destDir, name)
fs.copyFileSync(source, dest)
if (process.platform !== 'win32') fs.chmodSync(dest, 0o755)
console.log(`staged ${source} -> ${dest}`)
